# Copyright 2026 Red Hat, Inc.
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

"""Connectivity checks to EVPN tenant IPs, inside the VNI's VRF.

Tenant IPs of different EVPN VNIs may overlap: the same address can be
reachable in one VNI and not in another. Reaching a tenant IP from the
VTEP's global table is therefore ambiguous (and, before this, it only
worked because the tenant VRFs were leaked into the global one). The
helpers here run every check inside ``evpnvrf-<vni>`` on the VTEP.

:func:`from_config` returns one of two VTEPs, which differ only in
how a TCP connection is made inside the VRF:

* :class:`LocalEvpnVtep`, when the test host is the VTEP
  (``evpn_vtep_host`` unset): the socket is bound to the VRF device with
  ``SO_BINDTODEVICE``, in-process;
* :class:`RemoteEvpnVtep`, reached through SSH: SSH sessions and TCP
  requests are relayed by ``socat ... so-bindtodevice=<vrf>`` on the VTEP,
  which sets the same socket option. ``ip vrf exec`` is not used on
  purpose: it needs root and a SELinux domain transition.

Both send ICMP with ``ping -I <vrf>``. A remote VTEP therefore needs
``socat`` and ``ping`` installed; a local one does not need ``socat``.
"""

import shlex
import socket
import time

import netaddr
from oslo_log import log as logging
from tempest.lib import exceptions as lib_exc

from neutron_tempest_plugin.common import ip
from neutron_tempest_plugin.common import shell
from neutron_tempest_plugin.common import ssh
from neutron_tempest_plugin import config
from neutron_tempest_plugin import exceptions

CONF = config.CONF
LOG = logging.getLogger(__name__)


def vrf_name(vni):
    """Return the Linux/FRR VRF name used for an EVPN VNI."""
    return 'evpnvrf-%d' % vni


def _as_text(data):
    # Peers may answer with bytes that are not UTF-8 (e.g. an SSH server
    # after its banner): a check must get text back, not an exception.
    if isinstance(data, bytes):
        return data.decode('utf-8', 'replace')
    return data or ''


def _socat_address(host, port, vrf=None, connect_timeout=10):
    host = str(host)
    if netaddr.valid_ipv6(host):
        proto, host = 'TCP6', '[%s]' % host
    else:
        proto = 'TCP'
    address = '%s:%s:%s,connect-timeout=%d' % (
        proto, host, port, connect_timeout)
    if vrf:
        address += ',so-bindtodevice=%s' % vrf
    return address


def socat_command(vrf, host, port, connect_timeout=10):
    """Relay STDIO to host:port with a socket bound to the VRF device.

    Used as the VRF-aware replacement of tempest's ``nc <host> <port>`` SSH
    proxy channel. ``vrf`` may be None to test the global table.
    """
    return 'socat STDIO %s' % shlex.quote(
        _socat_address(host, port, vrf, connect_timeout))


def _printf_payload(payload):
    payload = _as_text(payload)
    # Keep the command on one line in the logs; printf expands the escapes.
    # '%%' so a payload cannot be taken as a printf conversion.
    return payload.replace('\\', '\\\\').replace(
        '\n', '\\n').replace('%', '%%')


def tcp_request_command(vrf, host, port, payload, timeout=10,
                        connect_timeout=10):
    """Send a payload to host:port from inside the VRF and return the reply.

    The VRF-aware replacement of the ``echo | nc`` checks: socat exits on
    the idle timeout (``-t1``) and the whole command is bounded by
    ``timeout``.
    """
    return 'printf %s | timeout %d socat -t1 STDIO %s' % (
        shlex.quote(_printf_payload(payload)), int(timeout),
        shlex.quote(_socat_address(host, port, vrf, connect_timeout)))


def connect_vrf_socket(host, port, vrf, timeout=None):
    """Return a TCP socket connected to host:port inside the VRF.

    The socket is bound to the VRF device with ``SO_BINDTODEVICE``, so the
    route lookup uses the VRF table. Raises OSError if it cannot connect.
    """
    family = socket.AF_INET6 if netaddr.valid_ipv6(host) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                        (vrf + '\0').encode('utf-8'))
        sock.connect((host, int(port)))
    except Exception:
        sock.close()
        raise
    return sock


class EvpnVtep:
    """The VTEP host, as seen by the EVPN connectivity checks.

    Get one with :func:`from_config`. ``vtep_ssh_client`` is None for a
    local VTEP. The same client is shared with
    :class:`~evpn_provisioner.EVPNVNIProvisioner`, so there is only one SSH
    connection to the VTEP.
    """

    def __init__(self, ssh_client=None):
        self.vtep_ssh_client = ssh_client

    def check_requirements(self):
        """Fail early when the VTEP lacks the commands the checks need."""

    def execute(self, command, **kwargs):
        return shell.execute(command, ssh_client=self.vtep_ssh_client,
                             **kwargs)

    def ping(self, ip_address, vni, count=1, timeout=1):
        """Return True if ip_address is reachable from inside the VNI VRF."""
        ping = 'ping6' if netaddr.valid_ipv6(ip_address) else 'ping'
        cmd = '%s -c%d -W%d -I %s %s' % (
            ping, count, timeout, shlex.quote(vrf_name(vni)),
            shlex.quote(ip_address))
        result = self.execute(cmd, check=False)
        return result.exit_status == 0

    def route_gateways(self, ip_address, vni):
        """Return the gateways of the route to ip_address in the VNI VRF.

        For a tenant IP learned through EVPN, these are the VTEP IPs of the
        remote chassis that terminate the VNI (more than one with ECMP).
        """
        ip_version = netaddr.IPAddress(ip_address).version
        routes = ip.IPCommand(ssh_client=self.vtep_ssh_client).list_routes(
            ip_address, vrf=vrf_name(vni), ip_version=ip_version)
        return [str(gateway) for route in routes for gateway in route.via_ips]

    def tcp_request(self, ip_address, port, vni, payload, timeout=10):
        """Send payload to ip_address:port from inside the VNI VRF.

        Returns whatever the peer sent back, as a string ('' when nothing
        could be sent or received, like ``nc`` with ``check=False``).
        """
        return _as_text(self._send_tcp(
            ip_address, port, vrf_name(vni), _as_text(payload), timeout))

    def _send_tcp(self, ip_address, port, vrf, payload, timeout):
        """Send payload inside the VRF; return the reply, str or bytes."""
        raise NotImplementedError

    def open_vrf_channel(self, host, port, vni, timeout=None):
        """Return a transport to host:port inside the VNI VRF, for paramiko.

        One attempt: :class:`VrfSSHClient` retries on OSError.
        """
        raise NotImplementedError

    def tempest_proxy_client(self):
        """Return the ``proxy_client`` given to tempest's SSH client."""
        raise NotImplementedError

    def ssh_client(self, host, username, pkey=None, key_filename=None,
                   vni=None, **kwargs):
        """Return an SSH client to host, connected in the VNI VRF."""
        return VrfSSHClient(
            host, username, pkey=pkey, key_filename=key_filename, vni=vni,
            vtep=self, **kwargs)


class LocalEvpnVtep(EvpnVtep):
    """The test host is the VTEP: sockets are bound to the VRF in-process."""

    def __init__(self):
        super().__init__(ssh_client=None)

    def _send_tcp(self, ip_address, port, vrf, payload, timeout):
        try:
            sock = connect_vrf_socket(ip_address, port, vrf, timeout=timeout)
        except OSError as e:
            LOG.debug('TCP request to %s:%s in %s failed to connect: %s',
                      ip_address, port, vrf, e)
            return ''
        chunks = []
        try:
            sock.sendall(payload.encode('utf-8'))
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            while True:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                chunks.append(chunk)
        except OSError as e:
            LOG.debug('TCP request to %s:%s in %s failed: %s',
                      ip_address, port, vrf, e)
        finally:
            sock.close()
        return b''.join(chunks)

    def open_vrf_channel(self, host, port, vni, timeout=None):
        sock = connect_vrf_socket(host, port, vrf_name(vni), timeout=timeout)
        # paramiko manages its own timeouts; leave the socket blocking.
        sock.settimeout(None)
        return sock

    def tempest_proxy_client(self):
        return _LocalVtepProxy()


class RemoteEvpnVtep(EvpnVtep):
    """The VTEP is reached through SSH: socat binds to the VRF there."""

    def check_requirements(self):
        for binary in ('socat', 'ping'):
            result = self.execute('command -v %s' % binary, check=False)
            if result.exit_status != 0 or not (result.stdout or '').strip():
                raise exceptions.EvpnVtepRequirementFailed(
                    host=self.vtep_ssh_client.host,
                    reason='%s is required on the EVPN VTEP host to run the '
                           'connectivity checks inside the VNI VRF; install '
                           'it there (e.g. dnf install %s)' % (binary, binary))

    def _send_tcp(self, ip_address, port, vrf, payload, timeout):
        command = tcp_request_command(vrf, ip_address, port, payload,
                                      timeout=timeout)
        LOG.debug('Executing command %r on remote host %r',
                  command, self.vtep_ssh_client.host)
        # Read the reply raw: tempest decodes it strictly as UTF-8.
        try:
            return self.vtep_ssh_client.exec_command(command, encoding=None)
        except lib_exc.SSHExecCommandFailed as e:
            # socat could not connect, or timeout expired: like nc with
            # check=False, return whatever was received.
            LOG.debug('TCP request to %s:%s in %s failed (exit status %s)',
                      ip_address, port, vrf, e.exit_status)
            return e.stdout
        except lib_exc.TimeoutException:
            LOG.debug('TCP request to %s:%s in %s timed out',
                      ip_address, port, vrf)
            return ''

    def open_vrf_channel(self, host, port, vni, timeout=None):
        conn = self.vtep_ssh_client._get_ssh_connection()
        channel = conn.get_transport().open_session()
        # Keep a reference to the connection to avoid g/c, as tempest does
        # (https://github.com/paramiko/paramiko/issues/440).
        channel._evpn_proxy_conn = conn
        channel.exec_command(socat_command(vrf_name(vni), host, port))
        return channel

    def tempest_proxy_client(self):
        return self.vtep_ssh_client


def from_config():
    """Return the VTEP described by the configuration.

    A :class:`LocalEvpnVtep` when ``evpn_vtep_host`` is unset (the test host
    is the VTEP), otherwise a :class:`RemoteEvpnVtep` reached through SSH.
    """
    opts = CONF.neutron_plugin_options
    if not opts.evpn_vtep_host:
        return LocalEvpnVtep()
    return RemoteEvpnVtep(ssh.Client(
        opts.evpn_vtep_host,
        opts.evpn_vtep_username,
        key_filename=opts.evpn_vtep_keyfile))


class _LocalVtepProxy:
    """Stands in for ``proxy_client`` when the VTEP is the local host.

    tempest's ``ssh.Client`` only calls ``_get_proxy_channel()`` when
    ``proxy_client`` is not None, and reads ``host``/``port``/``username``
    from it in ``__init__`` and ``_get_proxy_client_info()`` in the timeout
    path. The values are None so the proxy-loop check cannot match.
    """

    host = None
    port = None
    username = None

    @staticmethod
    def _get_proxy_client_info():
        return 'local VTEP (VRF-bound socket)'


class VrfSSHClient(ssh.Client):
    """SSH client whose transport is bound to the VRF of ``vni``.

    The transport paramiko uses, replacing tempest's ``nc <host> <port>``
    proxy channel, comes from :meth:`EvpnVtep.open_vrf_channel`: a local
    socket bound with ``SO_BINDTODEVICE``, or the STDIO of a ``socat``
    process running inside the VRF on a remote VTEP.
    """

    def __init__(self, *args, vni, vtep, **kwargs):
        self.vni = vni
        self.vtep = vtep
        kwargs.setdefault('proxy_client', vtep.tempest_proxy_client())
        # VM connections must not go through ssh_proxy_jump_host: the VTEP
        # client (when remote) already provides the transport.
        kwargs.setdefault('create_proxy_client', False)
        super().__init__(*args, **kwargs)

    def _get_proxy_channel(self):
        """Return the transport to the server inside the VNI VRF.

        tempest's ``ssh.Client`` builds the proxy channel before each SSH
        attempt but outside its retry block, so a failure here aborts the
        connection on the first try. Retry it for the same ``timeout``
        instead: right after a server reboot, resize or a subnet move the
        EVPN route needs a few seconds to converge.
        """
        start_time = time.time()
        sleep = 1.5
        while True:
            try:
                return self.vtep.open_vrf_channel(
                    self.host, self.port, self.vni,
                    timeout=self.channel_timeout)
            except OSError as e:
                if self._is_timed_out(start_time):
                    raise lib_exc.SSHTimeout(
                        host=self.host, user=self.username,
                        password=self.password) from e
                LOG.warning(
                    'Failed to reach %(host)s:%(port)s in %(vrf)s '
                    '(%(error)s). Retrying in %(sleep)s seconds.',
                    {'host': self.host, 'port': self.port,
                     'vrf': vrf_name(self.vni), 'error': e,
                     'sleep': sleep})
                time.sleep(sleep)
                sleep += 1
