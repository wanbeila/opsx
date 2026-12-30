// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package mysqlarchive defines the versioned, local MySQL SQL archive shared
// by SSH export, offline verification and new-database import.
package mysqlarchive

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	MaxManifest = 4 << 20
	header      = "-- OPSX MYSQL 1 "
)

var identifier = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,63}$")
var invalid = errors.New("MySQL 归档不完整或校验失败")

type Manifest struct {
	Database, Charset, Collation string
	Tables                       []string
	Indexes                      []Index
	Views                        []View
}

type Index struct {
	Table, Name, Column string
	Sequence            int
	NonUnique           bool
}

type View struct {
	Name, Charset, Collation, Check, Updatable, Definition string
	Tables                                                 []string
}

func ValidDatabase(s string) bool {
	switch strings.ToLower(s) {
	case "mysql", "sys", "performance_schema", "information_schema":
		return false
	}
	return identifier.MatchString(s)
}

var targetName = regexp.MustCompile("^[a-z][a-z0-9_]{0,63}$")

// ValidTarget is shared by approval validation and the SSH import boundary.
func ValidTarget(source, target string) bool {
	return targetName.MatchString(target) && ValidDatabase(target) && !strings.EqualFold(source, target)
}

func (m Manifest) Validate() error {
	if !ValidDatabase(m.Database) || !identifier.MatchString(m.Charset) || !identifier.MatchString(m.Collation) || len(m.Tables) == 0 {
		return errors.New("需要有效的 MySQL 业务库及至少一张 InnoDB 基表")
	}
	tables := make(map[string]bool)
	for _, t := range m.Tables {
		if !identifier.MatchString(t) || tables[t] {
			return errors.New("不支持该 MySQL 表名或表名重复")
		}
		tables[t] = true
	}
	seq := map[[2]string]int{}
	for _, idx := range m.Indexes {
		key := [2]string{idx.Table, idx.Name}
		seq[key]++
		if !tables[idx.Table] || !identifier.MatchString(idx.Name) || !identifier.MatchString(idx.Column) || idx.Sequence != seq[key] {
			return errors.New("不支持该 MySQL 索引或列名")
		}
	}
	views := map[string]bool{}
	for _, v := range m.Views {
		if !identifier.MatchString(v.Name) || tables[v.Name] || views[v.Name] || !identifier.MatchString(v.Charset) || !identifier.MatchString(v.Collation) ||
			(v.Check != "NONE" && v.Check != "LOCAL" && v.Check != "CASCADED") ||
			(v.Updatable != "YES" && v.Updatable != "NO") || (v.Updatable == "NO" && v.Check != "NONE") ||
			len(v.Tables) == 0 || !strings.HasPrefix(strings.ToLower(v.Definition), "select ") {
			return errors.New("仅支持依赖同库基表的普通 MySQL 视图")
		}
		if _, err := v.LocalSQL(""); err != nil {
			return err
		}
		views[v.Name] = true
		for _, t := range v.Tables {
			if !tables[t] {
				return errors.New("MySQL 视图依赖非同库基表")
			}
		}
	}
	return nil
}

// Open reads only the bounded, canonical SQL comment. Restore uses the
// returned reader (including buffered bytes) after the file has passed Check.
func Open(in io.Reader, database string) (Manifest, *bufio.Reader, error) {
	var m Manifest
	if in == nil {
		return m, nil, invalid
	}
	r := bufio.NewReaderSize(in, 64<<10)
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > MaxManifest {
			return m, nil, invalid
		}
		line = append(line, part...)
		if err == nil {
			break
		}
		if err != bufio.ErrBufferFull {
			return m, nil, invalid
		}
	}
	payload, ok := bytes.CutPrefix(line, []byte(header))
	if !ok || json.Unmarshal(payload, &m) != nil || m.Validate() != nil || (database != "" && m.Database != database) {
		return Manifest{}, nil, invalid
	}
	canonical, _ := json.Marshal(m)
	if !bytes.Equal(payload, append(canonical, '\n')) {
		return Manifest{}, nil, invalid
	}
	return m, r, nil
}

// Write publishes the final comment only after the producer (including its
// post-dump inventory check) succeeds. Closing the pipe wakes either side
// immediately if the remote stream or the local file fails.
func Write(m Manifest, out io.Writer, produce func(io.Writer) error) error {
	if err := m.Validate(); err != nil {
		return err
	}
	pr, pw := io.Pipe()
	complete := make(chan error, 1)
	go func() {
		err := transfer(m, bufio.NewReaderSize(pr, 64<<10), out)
		_ = pr.CloseWithError(err)
		complete <- err
	}()
	err := produce(pw)
	_ = pw.CloseWithError(err)
	result := <-complete
	if err != nil {
		return err
	}
	return result
}

// Check verifies file integrity through EOF. Only a restore drill checks
// that the SQL actually imports and that restored objects are usable.
func Check(in io.Reader, database string) error {
	m, r, err := Open(in, database)
	if err != nil {
		return err
	}
	return transfer(m, r, nil)
}

func transfer(m Manifest, r *bufio.Reader, out io.Writer) error {
	h := sha256.New()
	var dst io.Writer = h
	if out != nil {
		dst = io.MultiWriter(out, h)
	}
	data, _ := json.Marshal(m)
	if len(header)+len(data)+1 > MaxManifest {
		return errors.New("MySQL 对象清单过大")
	}
	n, err := fmt.Fprintf(dst, "%s%s\n", header, data)
	if err != nil {
		return err
	}
	total := int64(n)
	// Inspect only the start of each line. Extended INSERTs and BLOB values
	// may be much larger than the control plane's memory budget.
	first, continuation := true, false
	created, dumped := 0, 0
	for {
		part, err := r.ReadSlice('\n')
		if err != nil && err != bufio.ErrBufferFull {
			return invalid
		}
		if _, err := dst.Write(part); err != nil {
			return err
		}
		total += int64(len(part))
		start := !continuation
		continuation = err == bufio.ErrBufferFull
		if !start {
			continue
		}
		line := string(part[:min(128, len(part))])
		switch {
		case first:
			if !strings.HasPrefix(line, "-- MySQL dump ") {
				return invalid
			}
			first = false
		case strings.HasPrefix(line, "CREATE TABLE "):
			if created != dumped || created >= len(m.Tables) || line != "CREATE TABLE `"+m.Tables[created]+"` (\n" {
				return invalid
			}
			created++
		case strings.HasPrefix(line, "-- Dumping data for table "):
			if dumped >= created || line != "-- Dumping data for table `"+m.Tables[dumped]+"`\n" {
				return invalid
			}
			dumped++

		case line == "-- Dump completed\n":
			if dumped != len(m.Tables) {
				return invalid
			}
			end := fmt.Sprintf("-- OPSX MYSQL END 1 %d %x\n", total, h.Sum(nil))
			if out == nil {
				trailer, err := r.ReadSlice('\n')
				if err != nil || string(trailer) != end {
					return invalid
				}
			}
			if _, err := r.ReadByte(); err != io.EOF {
				return invalid
			}
			if out != nil {
				n, err := io.WriteString(out, end)
				if n != len(end) && err == nil {
					return io.ErrShortWrite
				}
				return err
			}
			return nil
		default:
			// These commands never occur in a single-schema, base-table dump.
			prefix := strings.ToUpper(strings.TrimSpace(line))
			if strings.HasPrefix(prefix, "USE ") || strings.HasPrefix(prefix, "CREATE ") || strings.HasPrefix(prefix, "DROP ") || strings.HasPrefix(prefix, "MYSQLDUMP:") || strings.HasPrefix(prefix, "WARNING:") {
				return invalid
			}
		}
	}
}

// LocalSQL uses canonical VIEW_DEFINITION backtick identifiers. Strip only schema
// tokens followed by known base tables. Quoted string contents are opaque.
// An empty database validates an already localized archive definition.
func (v View) LocalSQL(database string) (string, error) {
	return v.localSQL(database, "")
}

// ValidateTarget checks localized column qualifiers before creating a database.
// A target matching an alias would make the restored inventory ambiguous.
func (v View) ValidateTarget(target string) error {
	_, err := v.localSQL("", target)
	return err
}

func (v View) localSQL(database, target string) (string, error) {
	invalid := errors.New("MySQL 视图定义或依赖无法安全转换")
	sql := v.Definition
	deps := map[string]bool{}
	for _, t := range v.Tables {
		deps[t] = database == ""
	}
	// Parentheses after FROM or JOIN group relations. Other parentheses
	// start expressions, where even FROM can be a function keyword (EXTRACT).
	type clause byte
	const (
		expression clause = iota
		selectList
		fromList
		wantTable
	)
	var scope clause
	var stack []clause
	var out strings.Builder
	for i := 0; i < len(sql); {
		start := i
		relation := scope == wantTable
		if relation && sql[i] != ' ' {
			scope = fromList
		}
		switch sql[i] {
		case '(':
			stack = append(stack, scope)
			scope = expression
			if relation {
				scope = wantTable
			}
			i++
		case ')':
			if len(stack) == 0 {
				return "", invalid
			}
			scope = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			i++
		case '\'':
			i++
			for {
				if i >= len(sql) {
					return "", invalid
				}
				c := sql[i]
				i++
				if c == '\\' {
					i++
					continue
				}
				if c == '\'' {
					if i < len(sql) && sql[i] == '\'' {
						i++
						continue
					}
					break
				}
			}
		case '\x60':
			name, _, ok := strings.Cut(sql[i+1:], "\x60")
			if !ok || !identifier.MatchString(name) {
				return "", invalid
			}
			i += len(name) + 2
			if strings.HasPrefix(sql[i:], ".\x60") {
				next, _, ok := strings.Cut(sql[i+2:], "\x60")
				if !ok || !identifier.MatchString(next) {
					return "", invalid
				}
				tail := sql[i+len(next)+3:]
				if name == target {
					return "", errors.New("MySQL 目标库名与视图中的表名或别名冲突，请更换库名")
				}
				if name == database {
					if !relation && !strings.HasPrefix(tail, ".") {
						return "", invalid
					}
					if _, ok := deps[next]; !ok {
						return "", invalid
					}
					deps[next] = true
					i++
					continue
				}
				if relation || strings.HasPrefix(tail, ".") || strings.HasPrefix(tail, "(") {
					return "", invalid
				}
				i++
			}
		case '.':
			if i == 0 || i+1 >= len(sql) || sql[i-1] < '0' || sql[i-1] > '9' || sql[i+1] < '0' || sql[i+1] > '9' {
				return "", invalid
			}
			i++
		case ';', '#', '\\', '"', 0, '\n', '\r', '@':
			return "", invalid
		default:
			if strings.HasPrefix(sql[i:], "--") || strings.HasPrefix(sql[i:], "/*") {
				return "", invalid
			}
			switch {
			case (i == 0 || sql[i-1] == '(' || sql[i-1] == ' ') && strings.HasPrefix(sql[i:], "select "):
				scope = selectList
				i += len("select ")
			case scope == selectList && strings.HasPrefix(sql[i:], " from "):
				scope = wantTable
				i += len(" from ")
			case scope == fromList && strings.HasPrefix(sql[i:], " join "):
				scope = wantTable
				i += len(" join ")
			default:
				i++
			}
		}
		out.WriteString(sql[start:i])
	}
	if len(stack) != 0 {
		return "", invalid
	}
	for _, seen := range deps {
		if !seen {
			return "", invalid
		}
	}
	return out.String(), nil
}
