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

import netaddr
import testtools

from tempest.common import waiters
from tempest.lib.common import api_microversion_fixture
from tempest.lib.common import api_version_request
from tempest.lib.common import api_version_utils
from tempest.lib.common.utils import data_utils
from tempest.lib import decorators

from neutron_tempest_plugin import config
from neutron_tempest_plugin.scenario import base
from neutron_tempest_plugin.scenario import evpn_mixin


CONF = config.CONF


class EvpnScenarioBase(evpn_mixin.EvpnTestMixin,
                       base.BaseAdminTempestTestCase):
    credentials = ['primary', 'admin']
    required_extensions = ['evpn']

    _ip_version = 4

    # No test-imposed minimum: Nova requests use the compute microversion
    # configured in tempest (CONF.compute.min_microversion), defaulting to
    # 2.1 when unset. The fixture in setUp makes this the version actually
    # sent to the API, which the live migration test relies on to decide
    # whether 'disk_over_commit' must be included.
    compute_min_microversion = None

    @classmethod
    def resource_setup(cls):
        super().resource_setup()
        cls.compute_request_microversion = (
            api_version_utils.select_request_microversion(
                cls.compute_min_microversion,
                CONF.compute.min_microversion))
        cls.setup_evpn()
        cls.network = cls.create_network()
        cls.subnet = cls.create_subnet(cls.network)
        cls.keypair = cls.create_keypair()

        cls.secgroup = cls.create_security_group(
            name=data_utils.rand_name('evpn-secgroup'))
        cls.create_loginable_secgroup_rule(
            secgroup_id=cls.secgroup['id'])
        cls.create_pingable_secgroup_rule(
            secgroup_id=cls.secgroup['id'])

        # No external gateway: an external network would add an ECMP
        # path for the EVPN learned route, causing OVN to load-balance
        # return traffic between the EVPN tunnel and the public network.
        cls.router = cls.create_router_by_client(
            is_admin=True,
            external_network_id=None,
            evpn_vni=cls.vni)
        cls.admin_client.add_router_interface_with_subnet_id(
            cls.router['id'], cls.subnet['id'],
            advertise_host=True)

    @classmethod
    def resource_cleanup(cls):
        cls._try_delete_resource(
            cls.admin_client.remove_router_interface_with_subnet_id,
            cls.router['id'], cls.subnet['id'])
        super().resource_cleanup()

    def setUp(self):
        super().setUp()
        # Force Nova requests to use the configured compute microversion, so
        # the microversion checks below reflect the version the API actually
        # uses (mirrors neutron_tempest_plugin.scenario.test_pvlan_migration).
        self.useFixture(api_microversion_fixture.APIMicroversionFixture(
            compute_microversion=self.compute_request_microversion))

    def _create_evpn_server(self, **kwargs):
        server = self.create_server(
            flavor_ref=CONF.compute.flavor_ref,
            image_ref=CONF.compute.image_ref,
            key_name=self.keypair['name'],
            networks=[{'uuid': self.network['id']}],
            security_groups=[
                {'name': self.secgroup['name']}],
            **kwargs)
        port = self.client.list_ports(
            network_id=self.network['id'],
            device_id=server['server']['id'])['ports'][0]
        private_ip = port['fixed_ips'][0]['ip_address']
        return server['server'], port, private_ip

    def _get_server_host(self, server_id):
        server = self.os_admin.servers_client.show_server(
            server_id)['server']
        return server['OS-EXT-SRV-ATTR:host']


class NetworkEvpnTest(EvpnScenarioBase):

    def _test_evpn_server_connectivity_action(self, action,
                                              return_action,
                                              expected_state):
        server, _, private_ip = self._create_evpn_server()
        self.check_evpn_connectivity(private_ip)
        action(server['id'])
        self.wait_for_server_status(server, expected_state)
        self.ping_evpn(private_ip, should_succeed=False)
        return_action(server['id'])
        self.wait_for_server_active(server)
        self.check_evpn_connectivity(private_ip)

    @decorators.idempotent_id('a1b2c3d4-e5f6-7890-abcd-ef1234567890')
    def test_basic_instance_evpn(self):
        _, _, private_ip = self._create_evpn_server()
        self.check_evpn_connectivity(private_ip)

    @decorators.idempotent_id('b2c3d4e5-f6a7-8901-bcde-f12345678901')
    def test_evpn_server_connectivity_stop_start(self):
        self._test_evpn_server_connectivity_action(
            action=self.os_primary.servers_client.stop_server,
            return_action=self.os_primary.servers_client.start_server,
            expected_state='SHUTOFF')

    @decorators.idempotent_id('c3d4e5f6-a7b8-9012-cdef-123456789012')
    def test_evpn_server_connectivity_reboot(self):
        server, _, private_ip = self._create_evpn_server()
        self.check_evpn_connectivity(private_ip)
        self.os_primary.servers_client.reboot_server(
            server['id'], type='SOFT')
        self.wait_for_server_active(server)
        self.check_evpn_connectivity(private_ip)

    @decorators.idempotent_id('0a1b2c3d-4e5f-6789-0abc-def123456789')
    def test_evpn_server_reuse_port(self):
        port = self.create_port(
            self.network,
            security_groups=[self.secgroup['id']])
        private_ip = port['fixed_ips'][0]['ip_address']
        server = self.create_server(
            flavor_ref=CONF.compute.flavor_ref,
            image_ref=CONF.compute.image_ref,
            key_name=self.keypair['name'],
            networks=[{'port': port['id']}],
            security_groups=[
                {'name': self.secgroup['name']}])
        self.check_evpn_connectivity(private_ip)
        self.os_primary.servers_client.delete_server(
            server['server']['id'])
        waiters.wait_for_server_termination(
            self.os_primary.servers_client,
            server['server']['id'])
        self.create_server(
            flavor_ref=CONF.compute.flavor_ref,
            image_ref=CONF.compute.image_ref,
            key_name=self.keypair['name'],
            networks=[{'port': port['id']}],
            security_groups=[
                {'name': self.secgroup['name']}])
        self.check_evpn_connectivity(private_ip)

    @decorators.idempotent_id('e5f6a7b8-c9d0-1234-efab-345678901234')
    @testtools.skipUnless(CONF.compute_feature_enabled.pause,
                          'Pause is not available.')
    def test_evpn_server_connectivity_pause_unpause(self):
        self._test_evpn_server_connectivity_action(
            action=self.os_primary.servers_client.pause_server,
            return_action=self.os_primary.servers_client.unpause_server,
            expected_state='PAUSED')

    @decorators.idempotent_id('f6a7b8c9-d0e1-2345-fabc-456789012345')
    @testtools.skipUnless(CONF.compute_feature_enabled.suspend,
                          'Suspend is not available.')
    def test_evpn_server_connectivity_suspend_resume(self):
        self._test_evpn_server_connectivity_action(
            action=self.os_primary.servers_client.suspend_server,
            return_action=self.os_primary.servers_client.resume_server,
            expected_state='SUSPENDED')

    @decorators.idempotent_id('a7b8c9d0-e1f2-3456-abcd-567890123456')
    @testtools.skipUnless(CONF.compute_feature_enabled.resize,
                          'Resize is not available.')
    def test_evpn_server_connectivity_resize(self):
        server, _, private_ip = self._create_evpn_server()
        self.check_evpn_connectivity(private_ip)
        self.os_primary.servers_client.resize_server(
            server['id'], flavor_ref=CONF.compute.flavor_ref_alt)
        self.wait_for_server_status(server, 'VERIFY_RESIZE')
        self.os_primary.servers_client.confirm_resize_server(
            server['id'])
        self.wait_for_server_active(server)
        self.check_evpn_connectivity(private_ip)

    @decorators.idempotent_id('b8c9d0e1-f2a3-4567-bcde-678901234567')
    @testtools.skipUnless(CONF.compute_feature_enabled.cold_migration,
                          'Cold migration is not available.')
    @testtools.skipUnless(CONF.compute.min_compute_nodes > 1,
                          'Less than 2 compute nodes, skipping multinode '
                          'tests.')
    def test_evpn_server_connectivity_cold_migration(self):
        server, _, private_ip = self._create_evpn_server()
        self.check_evpn_connectivity(private_ip)
        src_host = self._get_server_host(server['id'])
        self.os_admin.servers_client.migrate_server(server['id'])
        self.wait_for_server_status(server, 'VERIFY_RESIZE')
        self.os_primary.servers_client.confirm_resize_server(
            server['id'])
        self.wait_for_server_active(server)
        self.check_evpn_connectivity(private_ip)
        dst_host = self._get_server_host(server['id'])
        self.assertNotEqual(src_host, dst_host)

    @decorators.idempotent_id('c9d0e1f2-a3b4-5678-cdef-789012345678')
    @testtools.skipUnless(CONF.compute_feature_enabled.live_migration,
                          'Live migration is not available.')
    @testtools.skipUnless(CONF.compute.min_compute_nodes > 1,
                          'Less than 2 compute nodes, skipping multinode '
                          'tests.')
    def test_evpn_server_connectivity_live_migration(self):
        server, _, private_ip = self._create_evpn_server()
        self.check_evpn_connectivity(private_ip)
        src_host = self._get_server_host(server['id'])
        block_migration = (CONF.compute_feature_enabled.
                           block_migration_for_live_migration)
        migration_kwargs = dict(
            host=None, block_migration=block_migration)
        # 'disk_over_commit' is required up to compute microversion 2.24 and
        # was removed in 2.25. Mirror tempest's
        # is_requested_microversion_compatible('2.24') (not available here,
        # as this scenario test does not inherit the compute test base) using
        # the actually requested microversion set by the fixture in setUp: an
        # unset microversion parses as a null (0.0) version, so the parameter
        # is sent by default and only dropped from microversion 2.25 onwards.
        request_microversion = api_version_request.APIVersionRequest(
            self.compute_request_microversion)
        if request_microversion <= api_version_request.APIVersionRequest(
                '2.24'):
            migration_kwargs['disk_over_commit'] = False
        self.os_admin.servers_client.live_migrate_server(
            server['id'], **migration_kwargs)
        self.wait_for_server_active(server)
        self.check_evpn_connectivity(private_ip)
        dst_host = self._get_server_host(server['id'])
        self.assertNotEqual(src_host, dst_host)

    @decorators.idempotent_id('1e2f3a4b-5c6d-7890-abcd-ef123456789a')
    @testtools.skipUnless(
        CONF.neutron_plugin_options.evpn_vtep_ip,
        'Dynamic VNI provisioning is not configured.')
    def test_evpn_subnet_move_between_vnis(self):
        # Move a subnet between two EVPN routers that use different
        # dynamically allocated VNIs and verify connectivity on each.
        vni1 = self.new_vni()
        vni2 = self.new_vni()
        network = self.create_network()
        subnet = self.create_subnet(network)
        router1 = self.create_router_by_client(
            is_admin=True,
            external_network_id=None,
            evpn_vni=vni1)
        router2 = self.create_router_by_client(
            is_admin=True,
            external_network_id=None,
            evpn_vni=vni2)

        self.admin_client.add_router_interface_with_subnet_id(
            router1['id'], subnet['id'], advertise_host=True)
        self.addCleanup(
            self._try_delete_resource,
            self.admin_client.remove_router_interface_with_subnet_id,
            router1['id'], subnet['id'])
        self.addCleanup(
            self._try_delete_resource,
            self.admin_client.remove_router_interface_with_subnet_id,
            router2['id'], subnet['id'])

        server = self.create_server(
            flavor_ref=CONF.compute.flavor_ref,
            image_ref=CONF.compute.image_ref,
            key_name=self.keypair['name'],
            networks=[{'uuid': network['id']}],
            security_groups=[
                {'name': self.secgroup['name']}])
        port = self.client.list_ports(
            network_id=network['id'],
            device_id=server['server']['id'])['ports'][0]
        private_ip = port['fixed_ips'][0]['ip_address']

        self.check_evpn_connectivity(private_ip, vni1)

        self.admin_client.remove_router_interface_with_subnet_id(
            router1['id'], subnet['id'])
        self.ping_evpn(private_ip, vni1, should_succeed=False)

        self.admin_client.add_router_interface_with_subnet_id(
            router2['id'], subnet['id'], advertise_host=True)
        self.check_evpn_connectivity(private_ip, vni2)
        # The old VNI must not reach the tenant IP any more: with overlapping
        # tenant addresses, being reachable in one VNI says nothing about the
        # other.
        self.ping_evpn(private_ip, vni1, should_succeed=False)

    @decorators.idempotent_id('d0e1f2a3-b4c5-6789-def0-234567890abc')
    @testtools.skipUnless(
        CONF.neutron_plugin_options.evpn_vtep_ip,
        'Dynamic VNI provisioning is not configured.')
    def test_evpn_overlapping_tenant_ips(self):
        # Tenant IPs are private to a VNI, so the same address can live in
        # two VNIs at once. Check that each VRF reaches its own server.
        vni1 = self.vni
        vni2 = self.new_vni()

        network2 = self.create_network()
        # The create_subnet wrapper never reuses a CIDR reserved by this
        # class, so create the overlapping subnet through the client.
        subnet2 = self.client.create_subnet(
            network_id=network2['id'],
            cidr=self.subnet['cidr'],
            ip_version=self._ip_version,
            name=data_utils.rand_name('subnet-overlap'))['subnet']
        self.assertEqual(self.subnet['cidr'], subnet2['cidr'])

        router2 = self.create_router_by_client(
            is_admin=True,
            external_network_id=None,
            evpn_vni=vni2)
        self.admin_client.add_router_interface_with_subnet_id(
            router2['id'], subnet2['id'], advertise_host=True)
        self.addCleanup(
            self._try_delete_resource,
            self.admin_client.remove_router_interface_with_subnet_id,
            router2['id'], subnet2['id'])

        # The first server gets an address from the automatic allocation
        # pool; the second one is forced to reuse it.
        server1, _, ip1 = self._create_evpn_server()
        server2 = self.create_server(
            flavor_ref=CONF.compute.flavor_ref,
            image_ref=CONF.compute.image_ref,
            key_name=self.keypair['name'],
            networks=[{'uuid': network2['id'], 'fixed_ip': ip1}],
            security_groups=[
                {'name': self.secgroup['name']}])['server']
        port2 = self.client.list_ports(
            network_id=network2['id'],
            device_id=server2['id'])['ports'][0]
        self.assertEqual(ip1, port2['fixed_ips'][0]['ip_address'])

        # Each VRF must reach its own server. The hostname, set from the
        # server name, tells them apart even though they share the same
        # tenant IP: if the VNI were ignored, one check would fail.
        for vni, server in ((vni1, server1), (vni2, server2)):
            name = self.os_primary.servers_client.show_server(
                server['id'])['server']['name']
            hostname = self.evpn_ssh_client(ip1, vni=vni).get_hostname()
            self.assertIn(name, hostname)

    @staticmethod
    def _host_cidr(ip_address, prefixlen=29):
        # Smallest CIDR, from /prefixlen up, where ip_address is a usable
        # host address (not the network or the broadcast address).
        ip_address = netaddr.IPAddress(ip_address)
        for plen in range(prefixlen, 0, -1):
            cidr = netaddr.IPNetwork('%s/%d' % (ip_address, plen)).cidr
            if ip_address not in (cidr.network, cidr.broadcast):
                return cidr

    @decorators.idempotent_id('061b22ad-e22d-496f-8903-ce368a1705a4')
    @testtools.skipUnless(
        CONF.neutron_plugin_options.evpn_vtep_ip,
        'Dynamic VNI provisioning is not configured.')
    def test_evpn_tenant_ip_equal_to_vtep_ip(self):
        # VTEP IPs belong to the underlay, so a tenant IP may be equal to the
        # VTEP IP of a chassis. Use the chassis that terminates the VNI: there
        # the address is both a local underlay address and the route to a
        # server inside the VNI VRF, and the VXLAN packets sent to it carry
        # the same address as inner destination.
        _, _, ip1 = self._create_evpn_server()
        self.check_evpn_connectivity(ip1)

        # The route to a tenant IP in the VNI VRF of the external VTEP points
        # to the VTEP IP of the chassis that terminates the VNI.
        gateways = self.evpn_vtep.route_gateways(ip1, self.vni)
        self.assertNotEmpty(
            gateways, 'No route to %s in the VRF of VNI %d on the VTEP' % (
                ip1, self.vni))
        vtep_ip = gateways[0]

        cidr = self._host_cidr(vtep_ip)
        gateway = next(host for host in cidr.iter_hosts()
                       if str(host) != vtep_ip)
        # Keep the VTEP IP out of the allocation pool, so that no other port
        # (e.g. the DHCP/metadata port) takes it before the server does.
        pool = (netaddr.IPSet(cidr.iter_hosts()) -
                netaddr.IPSet([vtep_ip, gateway]))
        network2 = self.create_network()
        subnet2 = self.create_subnet(
            network2, cidr=cidr, gateway=gateway,
            allocation_pools=[{'start': str(ip_range[0]),
                               'end': str(ip_range[-1])}
                              for ip_range in pool.iter_ipranges()])
        # Same router, hence same VNI and same terminating chassis.
        self.admin_client.add_router_interface_with_subnet_id(
            self.router['id'], subnet2['id'], advertise_host=True)
        self.addCleanup(
            self._try_delete_resource,
            self.admin_client.remove_router_interface_with_subnet_id,
            self.router['id'], subnet2['id'])

        server2 = self.create_server(
            flavor_ref=CONF.compute.flavor_ref,
            image_ref=CONF.compute.image_ref,
            key_name=self.keypair['name'],
            networks=[{'uuid': network2['id'], 'fixed_ip': vtep_ip}],
            security_groups=[
                {'name': self.secgroup['name']}])['server']
        port2 = self.client.list_ports(
            network_id=network2['id'],
            device_id=server2['id'])['ports'][0]
        self.assertEqual(vtep_ip, port2['fixed_ips'][0]['ip_address'])

        # The VTEP IP must reach the server, not the chassis: the hostname,
        # set from the server name, tells them apart.
        name2 = self.os_primary.servers_client.show_server(
            server2['id'])['server']['name']
        ssh_client2 = self.evpn_ssh_client(vtep_ip)
        self.assertIn(name2, ssh_client2.get_hostname())
        # The underlay is not affected: the other server is still reached
        # through VXLAN to the same chassis VTEP IP.
        self.check_evpn_connectivity(ip1)
        # And a server with the VTEP IP routes to the rest of the VNI.
        self.check_remote_connectivity(ssh_client2, ip1)
