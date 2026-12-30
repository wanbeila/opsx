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

package sshdeploy

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/suaniao-tech/opsx/internal/apparchive"
)

func TestAppMountIdentity(t *testing.T) {
	// Exercise the production probe with real temporary inodes and fake Docker
	// and Linux procfs data. No switches in the shipped program bypass checks.
	cmd := exec.Command("python3", "-I", "-c", appProbe+appMountFixture)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.Equal(t, "ok\n", string(out))
}

const appMountFixture = `
import tempfile
from pathlib import Path
from unittest.mock import patch

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp).resolve()
    release = root / 'apps' / 'site'
    (release / 'shared').mkdir(parents=True)
    meta = release / '.opsx-compose.env'
    meta.write_text('OPSX_COMPOSE_PROJECT=site\nOPSX_COMPOSE_FILE=docker-compose.yml\n')
    config = release / 'shared/default.conf'
    config.write_text('synthetic')
    data = root / 'data'
    html = data / 'html'
    html.mkdir(parents=True)
    volume = root / 'storage' / 'opaque'
    volume.mkdir(parents=True)
    src = dict(DeploymentID='dep', Dir=str(release), DataDir=str(data),
               Image='nginx:1.27-alpine', Scope='nginx_bind',
               ConfigSHA256=hashlib.sha256(config.read_bytes()).hexdigest(), Fingerprint='')
    cid = 'a' * 64
    consumers = [cid]
    others = []
    peer = dict(Id='d'*64, Pid=345, Status='running', Mounts=others)
    peer_mounts = [('0:2','/','/')]
    conf = dict(Type='bind', Source=str(config), Destination='/etc/nginx/conf.d/default.conf', RW=False)
    site = dict(Type='bind', Source=str(html), Destination='/usr/share/nginx/html', RW=True)
    container = dict(Id=cid, Image='sha256:'+'b'*64, ImageRef=src['Image'], Project='site',
                     Service='nginx', Status='running', Pid=123, Mounts=[site,conf])
    vol = dict(Name='site_site_html', Mountpoint=str(volume), Driver='local', Scope='local', Options=None,
               CreatedAt='2026-12-30T01:00:00Z', Labels={'com.docker.compose.project':'site','com.docker.compose.volume':'site_html'})
    def fake_docker(*args):
        if args[0:2] == ('volume','inspect'):
            return json.dumps(vol)
        if args[0] == 'inspect':
            if args[-1] == cid:
                return json.dumps(container)
            return json.dumps(peer)
        if args[0] == 'ps':
            if any('volume=' in x for x in args):
                return '\n'.join(consumers)
            if '--filter' in args:
                return cid
            return cid + ('\n'+'d'*64 if others else '')
        raise AssertionError(args)

    def probe():
        return inspect_app(src)[0]

    def rejects():
        try:
            probe()
        except (ValueError,OSError,KeyError):
            return
        raise AssertionError('accepted invalid source')

    def change(obj,key,value):
        with patch.dict(obj,{key:value}):
            rejects()

    with patch('__main__.docker',fake_docker), patch('__main__.mount_table',return_value=[('0:1','/','/')]) as mounts, \
         patch('__main__.container_stat',side_effect=lambda pid,path: os.stat(config if path==conf['Destination'] else site['Source'])) as mounted:
        for mode in ('bind','volume'):
            if mode == 'volume':
                src['Scope']='nginx_volume'
                site.update(Type='volume',Name=vol['Name'],Driver='local',Source=str(volume))
            before=probe()
            assert len(before)==64
            src['Fingerprint']=before
            base=Path(site['Source'])
            (base / 'index.html').write_text('news')
            assert probe()==before
            # A replacement of both the ps ID and the inspected container
            # still has to match the persisted fingerprint.
            old_cid = cid
            cid = 'c'*64
            with patch.dict(container,{'Id':cid}):
                consumers[0]=cid
                rejects()
            cid=old_cid
            consumers[0]=cid
            change(container,'Id','c'*64)
            change(container,'Image','sha256:'+'d'*64)
            change(container,'ImageRef','nginx:latest')
            change(container,'Project','another')
            change(container,'Status','paused')
            change(container,'Service','db')
            change(container,'Mounts',[site,conf,conf])
            change(conf,'Source',str(meta))
            change(conf,'RW',True)
            change(site,'Destination','/other')
            change(src,'ConfigSHA256','f'*64)
            with patch('__main__.container_stat',return_value=os.stat(meta)):
                rejects()
            mounts.return_value.append(('0:1','/',str(base/'dir')))
            rejects()
            mounts.return_value.pop()
            mounts.return_value.append(('0:1',str(base),'/another'))
            rejects()
            mounts.return_value.pop()
            others.append(dict(Type='bind',Source=str(base.parent),Destination='/srv/site'))
            rejects()
            others.clear()
            # The other container keeps the original directory mounted even
            # though Docker's saved source now names a different directory.
            saved = root / "former"
            base.rename(saved)
            others.append(dict(Type='bind',Source=str(saved),Destination='/srv/site'))
            saved.rename(base)
            saved.mkdir()
            host_mounts = mounts.return_value
            with patch('__main__.mount_table',side_effect=lambda pid='self': peer_mounts if pid==345 else host_mounts):
                peer_mounts.append(('0:1',str(saved),'/srv/site'))
                assert probe()==before
                peer_mounts[-1] = ('0:3',str(base),'/srv/site')
                assert probe()==before  # Same text on an unrelated filesystem.
                for actual in (base, base.parent, base/'index.html', config):
                    peer_mounts[-1] = ('0:1',str(actual),'/srv/site')
                    rejects()
                peer_mounts.pop()
                rejects()  # No matching destination in a running namespace.
                change(peer, 'Pid', 0)
                with patch.dict(peer,Pid=0,Status='exited'):
                    assert probe()==before
                def inaccessible_peer(pid='self'):
                    if pid == 345:
                        raise PermissionError()
                    return host_mounts
                with patch('__main__.mount_table',side_effect=inaccessible_peer):
                    rejects()
            others.clear()
            saved.rmdir()
            # Even a perfectly matching file must not be read if it is a
            # separate bind mount in the privileged probe's namespace.
            mounts.return_value.append(('0:1','/external',str(meta)))
            with patch('__main__.read_fixed',wraps=read_fixed) as reader:
                rejects()
                reader.assert_not_called()
            mounts.return_value.pop()
            old=base.with_name('saved')
            base.rename(old)
            base.mkdir()
            rejects()
            base.rmdir()
            base.symlink_to(old)
            rejects()
            base.unlink()
            old.rename(base)
            parent=base.parent
            temp_dir=parent.with_name('renamed')
            parent.rename(temp_dir)
            parent.symlink_to(temp_dir)
            rejects()
            parent.unlink()
            temp_dir.rename(parent)
            assert probe()==before
            if mode == 'volume':
                change(vol,'CreatedAt','2026-12-30T02:00:00Z')
                change(vol,'Mountpoint','/')
                change(vol,'Driver','remote')
                change(vol,'Options',{'device':'/etc'})
                change(vol,'Labels',{})
                consumers.append('e'*64)
                rejects()
                consumers.pop()
            src['Fingerprint']=''
        meta.write_text('OPSX_COMPOSE_PROJECT=other')
        rejects()
print('ok')
`

func TestAppMountSSH(t *testing.T) {
	sum := strings.Repeat("a", 64)
	src := AppSource{DeploymentID: "d", Dir: "/srv/apps/site", DataDir: "/data/opsx-sites/site", Image: "nginx:1.27-alpine", Scope: apparchive.ScopeBind, ConfigSHA256: sum}
	for _, tc := range []struct {
		out, stderr string
		code        uint32
		want        string
	}{
		{sum + "\n", "", 0, ""},
		{"", "hidden/private", 127, "Python"},
		{"", "hidden/private", 1, "Docker"},
		{"", "hidden/private", 82, "配置"},
		{sum + "\n", "hidden/private", 0, "探测"},
		{"bad\n", "", 0, "探测"},
	} {
		client, _ := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) { return tc.out, tc.stderr, tc.code })
		got, err := client.InspectApp(t.Context(), src)
		if tc.want == "" {
			require.NoError(t, err)
			require.Equal(t, sum, got)
			continue
		}
		require.ErrorContains(t, err, tc.want)
		require.NotContains(t, err.Error(), "hidden")
		require.Empty(t, got)
	}
}
