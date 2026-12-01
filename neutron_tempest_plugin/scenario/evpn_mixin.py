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

from oslo_log import log as logging
from tempest.lib.common.utils import test_utils

from neutron_tempest_plugin.common import evpn_provisioner
from neutron_tempest_plugin.common import evpn_vtep
from neutron_tempest_plugin.common import ssh
from neutron_tempest_plugin import config

CONF = config.CONF
LOG = logging.getLogger(__name__)


class EvpnTestMixin:
    """Helpers for tests checking connectivity to EVPN tenant IPs.

    Host classes must derive from
    :class:`neutron_tempest_plugin.scenario.base.BaseTempestTestCase` and put
    this mixin first. They call ``setup_evpn()`` from their own
    ``resource_setup``; the mixin deliberately adds no ``resource_setup``, to
    keep the MRO simple.

    The checks run inside the VRF of the class VNI (``cls.vni``) on the
    VTEP, so tenant IPs that overlap between VNIs are disambiguated (the
    same address can be reachable in one VNI and not in another). Tests
    that handle several VNIs at once pass the VNI explicitly. In static VNI
    mode, where the test does not manage the VTEP, the checks keep using
    the global table, as they did before.

    The mixin also expects ``keypair``, set by the host class, for the
    default SSH key.
    """

    # Set by setup_evpn(). evpn_vtep and vni_provisioner None means static
    # VNI mode: no test-managed VRF, so the checks use the global table and
    # the configured evpn_vni.
    evpn_vtep = None
    vni_provisioner = None
    vni = None

    @classmethod
    def setup_evpn(cls):
        """Set up the VTEP, the VNI provisioner and the class VNI.

        With dynamic VNI provisioning (``evpn_vtep_ip`` set), check that the
        VTEP can run the checks, create the provisioner on the same VTEP SSH
        connection and allocate ``cls.vni``. Otherwise ``cls.vni`` is the
        configured ``evpn_vni``.
        """
        opts = CONF.neutron_plugin_options
        if not opts.evpn_vtep_ip:
            cls.evpn_vtep = None
            cls.vni_provisioner = None
            cls.vni = opts.evpn_vni
            return
        cls.evpn_vtep = evpn_vtep.from_config()
        cls.evpn_vtep.check_requirements()
        cls.vni_provisioner = evpn_provisioner.EVPNVNIProvisioner(
            vtep_ip=opts.evpn_vtep_ip,
            datapath_ip=opts.evpn_datapath_ip,
            vxlan_port=opts.evpn_vxlan_port,
            asn=opts.evpn_asn,
            peer_asn=opts.evpn_peer_asn,
            vni_range_start=opts.evpn_vni_range_start,
            vni_range_end=opts.evpn_vni_range_end,
            ssh_client=cls.evpn_vtep.vtep_ssh_client)
        cls.vni = cls.new_vni()

    @classmethod
    def new_vni(cls):
        """Allocate another VNI, deleted with the other class resources."""
        vni = cls.vni_provisioner.allocate_vni()
        cls.addClassResourceCleanup(cls.vni_provisioner.delete_vni, vni)
        return vni

    def _resolve_vni(self, vni):
        return self.vni if vni is None else vni

    def _uses_vrf(self, vni):
        # False in static VNI mode: there is no test-managed VRF to use.
        return vni is not None and self.evpn_vtep is not None

    def evpn_ssh_client(self, ip_address, vni=None, username=None,
                        pkey=None):
        """Return an SSH client to a tenant IP, in the VNI VRF if any."""
        vni = self._resolve_vni(vni)
        username = username or CONF.validation.image_ssh_user
        pkey = pkey or self.keypair['private_key']
        if not self._uses_vrf(vni):
            return ssh.Client(ip_address, username, pkey=pkey)
        return self.evpn_vtep.ssh_client(
            ip_address, username, pkey=pkey, vni=vni)

    def check_evpn_connectivity(self, ip_address, vni=None):
        self.check_connectivity(
            ssh_client=self.evpn_ssh_client(ip_address, vni))

    def ping_evpn(self, ip_address, vni=None, should_succeed=True,
                  timeout=None):
        vni = self._resolve_vni(vni)
        if not self._uses_vrf(vni):
            return self.ping_ip_address(
                ip_address, should_succeed=should_succeed,
                ping_timeout=timeout)

        timeout = timeout or CONF.validation.ping_timeout
        caller = test_utils.find_test_caller()
        LOG.debug('%(caller)s begins to ping %(ip)s in %(vrf)s in %(timeout)s '
                  'sec and the expected result is %(should_succeed)s', {
                      'caller': caller, 'ip': ip_address,
                      'vrf': evpn_vtep.vrf_name(vni), 'timeout': timeout,
                      'should_succeed':
                          'reachable' if should_succeed else 'unreachable'
                  })
        result = test_utils.call_until_true(
            lambda: self.evpn_vtep.ping(ip_address, vni) == should_succeed,
            timeout, 1)
        self.assertTrue(result)
        LOG.debug('%(caller)s finishes to ping %(ip)s in %(vrf)s in '
                  '%(timeout)s sec and the ping result is %(result)s', {
                      'caller': caller, 'ip': ip_address,
                      'vrf': evpn_vtep.vrf_name(vni), 'timeout': timeout,
                      'result': 'expected' if result else 'unexpected'
                  })
        return result

    def evpn_tcp_request(self, ip_address, port, vni=None,
                         payload='knock knock\n', timeout=10):
        """Send payload to a tenant IP:port; return the reply as a string."""
        vni = self._resolve_vni(vni)
        if not self._uses_vrf(vni):
            return self.nc_client(ip_address, port, 'tcp', timeout=timeout)
        return self.evpn_vtep.tcp_request(ip_address, port, vni, payload,
                                          timeout=timeout)
