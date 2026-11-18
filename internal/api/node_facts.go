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

package api

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

// factsView is the JSON representation of a node's reported host facts,
// decoded from the stored protobuf blob for the node-detail host-info tab.
type factsView struct {
	Hostname          string      `json:"hostname"`
	OS                string      `json:"os"`
	OSVersion         string      `json:"os_version"`
	Kernel            string      `json:"kernel"`
	Arch              string      `json:"arch"`
	CPUCores          int32       `json:"cpu_cores"`
	MemoryBytes       uint64      `json:"memory_bytes"`
	Disks             []diskView  `json:"disks"`
	Nics              []nicView   `json:"nics"`
	Timezone          string      `json:"timezone"`
	DockerVersion     string      `json:"docker_version"`
	ContainerdVersion string      `json:"containerd_version"`
	Selinux           string      `json:"selinux"`
	Firewall          string      `json:"firewall"`
}

type diskView struct {
	Mountpoint string `json:"mountpoint"`
	Device     string `json:"device"`
	Fstype     string `json:"fstype"`
	TotalBytes uint64 `json:"total_bytes"`
}

type nicView struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac"`
	Addrs []string `json:"addrs"`
}

func newFactsView(f *agentv1.Facts) factsView {
	v := factsView{
		Hostname:          f.GetHostname(),
		OS:                f.GetOs(),
		OSVersion:         f.GetOsVersion(),
		Kernel:            f.GetKernel(),
		Arch:              f.GetArch(),
		CPUCores:          f.GetCpuCores(),
		MemoryBytes:       f.GetMemoryBytes(),
		Disks:             make([]diskView, 0, len(f.GetDisks())),
		Nics:              make([]nicView, 0, len(f.GetNics())),
		Timezone:          f.GetTimezone(),
		DockerVersion:     f.GetDockerVersion(),
		ContainerdVersion: f.GetContainerdVersion(),
		Selinux:           f.GetSelinux(),
		Firewall:          f.GetFirewall(),
	}
	for _, d := range f.GetDisks() {
		v.Disks = append(v.Disks, diskView{
			Mountpoint: d.GetMountpoint(), Device: d.GetDevice(),
			Fstype: d.GetFstype(), TotalBytes: d.GetTotalBytes(),
		})
	}
	for _, n := range f.GetNics() {
		v.Nics = append(v.Nics, nicView{Name: n.GetName(), MAC: n.GetMac(), Addrs: n.GetAddrs()})
	}
	return v
}

// nodeFactsHandler serves GET /api/v1/nodes/{id}/facts: the latest reported
// host facts. A node that has never reported facts yields 404.
func nodeFactsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		blob, err := st.GetFacts(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no facts reported yet")
			return
		}
		if err != nil {
			slog.Error("api: get node facts", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var f agentv1.Facts
		if err := proto.Unmarshal(blob, &f); err != nil {
			slog.Error("api: decode node facts", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, newFactsView(&f))
	}
}

// factsHistoryEntry is one historical facts snapshot of a node.
type factsHistoryEntry struct {
	ChangedAt time.Time `json:"changed_at"`
	Facts     factsView `json:"facts"`
}

// nodeFactsHistoryHandler serves GET /api/v1/nodes/{id}/facts-history: the
// recorded facts changes (newest first), for the node-detail change-history
// tab.
func nodeFactsHistoryHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		if _, err := st.GetNode(r.Context(), id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "node not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		records, err := st.FactsHistory(r.Context(), id)
		if err != nil {
			slog.Error("api: node facts history", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		entries := make([]factsHistoryEntry, 0, len(records))
		for _, rec := range records {
			var f agentv1.Facts
			if err := proto.Unmarshal(rec.Facts, &f); err != nil {
				continue
			}
			entries = append(entries, factsHistoryEntry{ChangedAt: rec.ChangedAt, Facts: newFactsView(&f)})
		}
		writeJSON(w, http.StatusOK, map[string]any{"history": entries})
	}
}
