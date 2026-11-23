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

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// ErrLDAPDisabled means the LDAP URL is empty, so the entry is not offered.
var ErrLDAPDisabled = errors.New("LDAP 未启用")

// ErrLDAPTLS means a bind was refused because the connection is not TLS.
// ldap:// must upgrade with StartTLS before the bind. ldaps:// is TLS
// from the first byte.
var ErrLDAPTLS = errors.New("LDAP 需要 TLS")

var errLDAPBindFailed = errors.New("LDAP 绑定失败")

// errLDAPBindDN means the template names one directory entry for every
// username. An empty template uses the username itself. A template must
// contain %s so each person binds as a different entry.
var errLDAPBindDN = errors.New("LDAP 绑定 DN 必须包含 %s")

const ldapInvalidCredentials = 49

// ldapDial opens a TCP connection. Tests replace it to prove an empty
// URL never dials. The password is not part of this call.
var ldapDial = func(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

// ldapTLSRoots, when set, is the trust pool for the LDAP server.
// Production leaves it nil and uses the system pool. Tests install the
// server certificate here.
var ldapTLSRoots *x509.CertPool

// LoginLDAP binds username and password with a simple bind and returns
// the local user id. An empty URL returns ErrLDAPDisabled and does not
// dial. Unknown usernames are not created. The password is not logged.
func LoginLDAP(ctx context.Context, st Store, username, password string) (string, error) {
	raw, err := storedSetting(ctx, st, SettingLDAPURL)
	if err != nil {
		return "", err
	}
	if raw == "" {
		return "", ErrLDAPDisabled
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "ldap" && u.Scheme != "ldaps") {
		return "", fmt.Errorf("auth: ldap url")
	}
	addr, err := ldapHost(u)
	if err != nil {
		return "", err
	}
	conn, err := ldapDial(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("auth: ldap dial: %w", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(15 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	tlsCfg := &tls.Config{
		ServerName: u.Hostname(),
		RootCAs:    ldapTLSRoots,
		MinVersion: tls.VersionTLS12,
	}
	var secured net.Conn
	if u.Scheme == "ldaps" {
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return "", ErrLDAPTLS
		}
		secured = tlsConn
	} else {
		upgraded, err := ldapStartTLS(ctx, conn, tlsCfg)
		if err != nil {
			return "", ErrLDAPTLS
		}
		secured = upgraded
	}
	// Bind only on the TLS connection. A plaintext bind is not attempted.
	if password == "" {
		return "", errLDAPBindFailed
	}
	dn, err := ldapBindDN(ctx, st, username)
	if err != nil {
		return "", err
	}
	code, err := ldapBind(secured, dn, password)
	if err != nil {
		return "", err
	}
	if code != 0 {
		if code == ldapInvalidCredentials {
			if err := st.RecordLoginFailure(ctx, username); err != nil {
				return "", err
			}
		}
		return "", errLDAPBindFailed
	}
	user, err := st.GetUser(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		return "", ErrExternalIdentityUnknown
	}
	if err != nil {
		return "", err
	}
	return pendingExternalLogin(ctx, st, user)
}

func ldapHost(u *url.URL) (string, error) {
	port := u.Port()
	if port == "" {
		if u.Scheme == "ldaps" {
			port = "636"
		} else {
			port = "389"
		}
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func ldapBindDN(ctx context.Context, st Store, username string) (string, error) {
	tmpl, err := storedSetting(ctx, st, SettingLDAPBindDN)
	if err != nil {
		return "", err
	}
	if tmpl == "" {
		return username, nil
	}
	if strings.Contains(tmpl, "%s") {
		return strings.ReplaceAll(tmpl, "%s", username), nil
	}
	return "", errLDAPBindDN
}

func ldapStartTLS(ctx context.Context, conn net.Conn, cfg *tls.Config) (*tls.Conn, error) {
	req, err := ldapStartTLSRequest(1)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	_, op, err := readLDAPMessage(conn)
	if err != nil {
		return nil, err
	}
	if op.Class != asn1.ClassApplication || op.Tag != 24 {
		return nil, errors.New("auth: ldap starttls response")
	}
	code, err := ldapResultCode(op)
	if err != nil || code != 0 {
		return nil, errors.New("auth: ldap starttls")
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tlsConn, nil
}

func ldapBind(conn net.Conn, dn, password string) (int, error) {
	req, err := ldapSimpleBind(2, dn, password)
	if err != nil {
		return 0, err
	}
	if _, err := conn.Write(req); err != nil {
		return 0, err
	}
	_, op, err := readLDAPMessage(conn)
	if err != nil {
		return 0, err
	}
	if op.Class != asn1.ClassApplication || op.Tag != 1 {
		return 0, errors.New("auth: ldap bind response")
	}
	return ldapResultCode(op)
}

func ldapSimpleBind(messageID int, dn, password string) ([]byte, error) {
	version, err := asn1.Marshal(3)
	if err != nil {
		return nil, err
	}
	name, err := asn1.Marshal([]byte(dn))
	if err != nil {
		return nil, err
	}
	auth, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag:   0,
		Bytes: []byte(password),
	})
	if err != nil {
		return nil, err
	}
	body := append(append(version, name...), auth...)
	op, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassApplication,
		Tag:        0,
		IsCompound: true,
		Bytes:      body,
	})
	if err != nil {
		return nil, err
	}
	return ldapEnvelope(messageID, op)
}

func ldapStartTLSRequest(messageID int) ([]byte, error) {
	name, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag:   0,
		Bytes: []byte("1.3.6.1.4.1.1466.20037"),
	})
	if err != nil {
		return nil, err
	}
	op, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassApplication,
		Tag:        23,
		IsCompound: true,
		Bytes:      name,
	})
	if err != nil {
		return nil, err
	}
	return ldapEnvelope(messageID, op)
}

func ldapEnvelope(messageID int, op []byte) ([]byte, error) {
	idDER, err := asn1.Marshal(messageID)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      append(idDER, op...),
	})
}

func readLDAPMessage(r io.Reader) (int, asn1.RawValue, error) {
	raw, err := readBER(r)
	if err != nil {
		return 0, asn1.RawValue{}, err
	}
	var msg struct {
		ID int
		Op asn1.RawValue
	}
	if _, err := asn1.Unmarshal(raw, &msg); err != nil {
		return 0, asn1.RawValue{}, err
	}
	return msg.ID, msg.Op, nil
}

func ldapResultCode(op asn1.RawValue) (int, error) {
	// LDAP result codes are ENUMERATED (tag 10). encoding/asn1 unmarshals
	// an int only from INTEGER (tag 2), so rewrite the tag and keep using
	// the standard library for the value.
	raw := append([]byte(nil), op.Bytes...)
	if len(raw) == 0 {
		return 0, errors.New("auth: ldap result")
	}
	if raw[0] == 0x0a {
		raw[0] = 0x02
	}
	var code int
	if _, err := asn1.Unmarshal(raw, &code); err != nil {
		return 0, err
	}
	return code, nil
}

func readBER(r io.Reader) ([]byte, error) {
	var tag [1]byte
	if _, err := io.ReadFull(r, tag[:]); err != nil {
		return nil, err
	}
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return nil, err
	}
	var extra []byte
	length := int(first[0])
	if first[0]&0x80 != 0 {
		n := int(first[0] & 0x7f)
		if n == 0 || n > 4 {
			return nil, io.ErrUnexpectedEOF
		}
		extra = make([]byte, n)
		if _, err := io.ReadFull(r, extra); err != nil {
			return nil, err
		}
		length = 0
		for _, b := range extra {
			length = length<<8 | int(b)
		}
	}
	if length < 0 || length > 1<<20 {
		return nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 2+len(extra)+length)
	out = append(out, tag[0])
	out = append(out, first[0])
	out = append(out, extra...)
	return append(out, body...), nil
}
