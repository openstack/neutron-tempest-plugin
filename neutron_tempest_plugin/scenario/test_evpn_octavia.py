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

import importlib
import time

import netaddr
from neutron_lib import constants
from oslo_serialization import jsonutils
from tempest.common import compute
from tempest.lib.common.utils import data_utils
from tempest.lib import decorators
from tempest.lib import exceptions as lib_exc

from neutron_tempest_plugin.common import utils
from neutron_tempest_plugin import config
from neutron_tempest_plugin.scenario import test_evpn


CONF = config.CONF

# Avoid failures when octavia_tempest_plugin is not available (same approach
# as designate_tempest_plugin in test_dns_integration.py)
try:
    lb_waiters = importlib.import_module(
        'octavia_tempest_plugin.tests.waiters')
except ImportError:
    lb_waiters = None


class EvpnLbScenarioBase(test_evpn.EvpnScenarioBase):
    """Shared fixture for EVPN scenario tests that use an Octavia LB.

    Subclasses set LB_PROVIDER ('ovn', 'amphora', ...) and LB_ALGORITHM,
    and implement a test method using the helpers below.
    """

    LISTENER_PORT = 80
    MEMBER_PORT = 8080
    NUM_MEMBERS = 2
    LB_PROTOCOL = 'TCP'
    LB_PROVIDER = None
    LB_ALGORITHM = None
    # Upper bound for one request through the VIP (a successful one takes
    # about 2 seconds).
    REQUEST_TIMEOUT = 10

    @classmethod
    def skip_checks(cls):
        super().skip_checks()
        # The OTP check must be the first one: the [load_balancer] and
        # [service_available] load_balancer options are registered by that
        # plugin.
        if lb_waiters is None:
            raise cls.skipException('octavia-tempest-plugin is missing')
        if not CONF.service_available.load_balancer:
            raise cls.skipException('Octavia is not available')
        enabled_drivers = CONF.load_balancer.enabled_provider_drivers or {}
        if cls.LB_PROVIDER not in enabled_drivers:
            raise cls.skipException(
                'Octavia %s provider is required' % cls.LB_PROVIDER)

    @classmethod
    def setup_clients(cls):
        super().setup_clients()
        lb_clients = cls.os_tempest.load_balancer_v2
        cls.lb_client = lb_clients.LoadbalancerClient()
        cls.listener_client = lb_clients.ListenerClient()
        cls.pool_client = lb_clients.PoolClient()
        cls.member_client = lb_clients.MemberClient()

    @classmethod
    def resource_setup(cls):
        super().resource_setup()
        cls.create_security_group_rule(
            security_group_id=cls.secgroup['id'],
            protocol=constants.PROTO_NAME_TCP,
            direction=constants.INGRESS_DIRECTION,
            port_range_min=cls.MEMBER_PORT,
            port_range_max=cls.MEMBER_PORT)

    def _wait_for_lb_active(self, lb_id, creation=False):
        if creation:
            interval = CONF.load_balancer.lb_build_interval
            timeout = CONF.load_balancer.lb_build_timeout
        else:
            interval = CONF.load_balancer.check_interval
            timeout = CONF.load_balancer.check_timeout
        return lb_waiters.wait_for_status(
            self.lb_client.show_loadbalancer, lb_id,
            'provisioning_status', 'ACTIVE', interval, timeout)

    def _create_members(self):
        # Best effort: spreading the members over separate computes needs
        # enough computes and the DifferentHostFilter. The test still works
        # without it, since it only checks that every member answers.
        different_host = (
            CONF.compute.min_compute_nodes >= self.NUM_MEMBERS and
            compute.is_scheduler_filter_enabled('DifferentHostFilter'))
        members = []
        for _ in range(self.NUM_MEMBERS):
            kwargs = {'name': data_utils.rand_name('evpn-lb-member')}
            if members and different_host:
                kwargs['scheduler_hints'] = {
                    'different_host': [m['server']['id'] for m in members]}
            server, _, ip = self._create_evpn_server(**kwargs)
            self.check_evpn_connectivity(ip)
            self.ensure_nc_listen(
                self.evpn_ssh_client(ip), self.MEMBER_PORT,
                constants.PROTO_NAME_TCP, echo_msg=kwargs['name'],
                servers=[server])
            members.append(
                {'server': server, 'name': kwargs['name'], 'ip': ip})
        return members

    def _create_loadbalancer(self, **kwargs):
        lb = self.lb_client.create_loadbalancer(
            name=data_utils.rand_name('evpn-lb'),
            provider=self.LB_PROVIDER,
            vip_subnet_id=self.subnet['id'],
            **kwargs)
        # Registered after the servers, so the load balancer is deleted
        # first (LIFO), and the VIP port is gone before the subnet is removed.
        self.addCleanup(
            self.lb_client.cleanup_loadbalancer, lb['id'], cascade=True)
        return self._wait_for_lb_active(lb['id'], creation=True)

    def _create_pool_and_members(self, lb_id, members):
        """Create the listener, its pool and the pool members."""
        listener = self.listener_client.create_listener(
            protocol=self.LB_PROTOCOL,
            protocol_port=self.LISTENER_PORT,
            loadbalancer_id=lb_id,
            name=data_utils.rand_name('evpn-lb-listener'))
        self._wait_for_lb_active(lb_id)
        pool = self.pool_client.create_pool(
            protocol=self.LB_PROTOCOL,
            lb_algorithm=self.LB_ALGORITHM,
            listener_id=listener['id'],
            name=data_utils.rand_name('evpn-lb-pool'))
        self._wait_for_lb_active(lb_id)
        for member in members:
            self.member_client.create_member(
                pool_id=pool['id'],
                address=member['ip'],
                protocol_port=self.MEMBER_PORT,
                subnet_id=self.subnet['id'],
                name=member['name'])
            self._wait_for_lb_active(lb_id)

    def _check_lb_traffic(self, vip, members):
        # Load balancers may not spread traffic evenly (e.g. the OVN
        # provider hashes the source IP and port), so check that every
        # member answers at least once instead of counting requests.
        expected = {member['name'] for member in members}
        seen = set()

        def _all_members_answered():
            # A request racing a failover can connect to the amphora being
            # stopped and then retransmit its data to the new master, which
            # drops it without a reset (no connection tracking entry).
            output = self.evpn_tcp_request(
                vip, self.LISTENER_PORT, timeout=self.REQUEST_TIMEOUT)
            seen.update(set(output.split()) & expected)
            return seen == expected

        try:
            utils.wait_until_true(
                _all_members_answered,
                timeout=CONF.load_balancer.build_timeout)
        except utils.WaitTimeout:
            self._log_console_output([m['server'] for m in members])
            self._log_local_network_status()
            self.fail('No answer from members %s through the load balancer '
                      'VIP %s:%s' % (sorted(expected - seen), vip,
                                     self.LISTENER_PORT))

    def _test_evpn_lb_tcp_traffic(self, **lb_kwargs):
        """Create a load balancer and check traffic through its VIP.

        The EVPN router, network and subnet are created by the fixture's
        resource_setup(). This covers the rest of the scenario common to
        every provider:
        - create the member VMs and their backends,
        - create the load balancer, with its VIP on the EVPN subnet,
        - create a listener and pool, and add the members to it,
        - send requests to the VIP and check every member answers.

        Returns the created load balancer and members, so that callers
        needing more steps (e.g. a provider failover) do not have to
        create their own load balancer.
        """
        members = self._create_members()
        lb = self._create_loadbalancer(**lb_kwargs)
        self.assertEqual(self.LB_PROVIDER, lb['provider'])
        self.assertIn(netaddr.IPAddress(lb['vip_address']),
                      netaddr.IPNetwork(self.subnet['cidr']))
        self._create_pool_and_members(lb['id'], members)
        self._check_lb_traffic(lb['vip_address'], members)
        return lb, members


class NetworkEvpnOvnLbTest(EvpnLbScenarioBase):
    LB_PROVIDER = 'ovn'
    LB_ALGORITHM = 'SOURCE_IP_PORT'

    @decorators.idempotent_id('95b6b569-3cbd-4bc4-8892-cf6f74deb06b')
    def test_evpn_ovn_lb_tcp_traffic(self):
        self._test_evpn_lb_tcp_traffic()


class NetworkEvpnAmphoraLbTest(EvpnLbScenarioBase):
    LB_PROVIDER = 'amphora'
    LB_ALGORITHM = 'ROUND_ROBIN'

    # Octavia's per-amphora stats reach the controller with the health
    # manager's heartbeats (every 10 s by default): wait longer than that
    # between two samples before comparing total_connections.
    STATS_REFRESH_WAIT = 15

    @classmethod
    def setup_clients(cls):
        super().setup_clients()
        lb_admin_clients = cls.os_admin.load_balancer_v2
        cls.amphora_client = lb_admin_clients.AmphoraClient()
        cls.flavor_profile_client = lb_admin_clients.FlavorProfileClient()
        cls.flavor_client = lb_admin_clients.FlavorClient()

    def _create_active_standby_flavor(self):
        # Built by the test rather than relying on the deployment's default
        # topology, so it works regardless of how Octavia is configured.
        profile = self.flavor_profile_client.create_flavor_profile(
            name=data_utils.rand_name('evpn-lb-flavorprofile'),
            provider_name=self.LB_PROVIDER,
            flavor_data=jsonutils.dumps(
                {'loadbalancer_topology': 'ACTIVE_STANDBY'}))
        self.addCleanup(
            self.flavor_profile_client.delete_flavor_profile, profile['id'])
        flavor = self.flavor_client.create_flavor(
            name=data_utils.rand_name('evpn-lb-flavor'),
            flavor_profile_id=profile['id'], enabled=True)
        self.addCleanup(self.flavor_client.delete_flavor, flavor['id'])
        return flavor

    def _amphora_total_connections(self, amphora_id):
        try:
            stats = self.amphora_client.get_amphora_stats(amphora_id)
        except lib_exc.NotFound:
            # A replacement amphora has no stats until its first heartbeats
            # report them.
            return 0
        return sum(listener['total_connections'] for listener in stats)

    def _find_master_amphora(self, lb_id, vip, members):
        """Return the amphora currently holding the VIP.

        total_connections is cumulative per amphora, so an amphora that was
        master earlier can show a higher count than the current master (an
        amphora with "total_connections > 0" is not necessarily the master).
        Generate traffic and look for the amphora whose counter increased.

        The amphora "role" field cannot be used either: it is the keepalived
        priority assigned by Octavia, and a replacement amphora inherits the
        failed one's role. With keepalived's "nopreempt", the VIP can stay
        on the amphora with the BACKUP role after a failover.
        """
        amphorae = self.amphora_client.list_amphorae(
            query_params='loadbalancer_id=%s' % lb_id)
        self.assertEqual(
            2, len(amphorae),
            'Expected 2 amphorae for an active-standby load balancer, '
            'got %s' % amphorae)
        before = {amphora['id']: self._amphora_total_connections(
            amphora['id']) for amphora in amphorae}
        time.sleep(self.STATS_REFRESH_WAIT)
        self._check_lb_traffic(vip, members)
        time.sleep(self.STATS_REFRESH_WAIT)
        for amphora in amphorae:
            after = self._amphora_total_connections(amphora['id'])
            if after > before[amphora['id']]:
                return amphora
        self.fail('Could not find the master amphora of load balancer %s '
                  'from its connection stats' % lb_id)

    def _stop_master_amphora(self, lb_id, vip, members):
        master = self._find_master_amphora(lb_id, vip, members)
        self.os_admin.servers_client.stop_server(master['compute_id'])
        return master

    def _wait_for_failover_done(self, lb_id):
        # The health manager only notices a stopped amphora after missing
        # its heartbeats (heartbeat_timeout, 60 s by default), so the load
        # balancer is still ACTIVE right after the stop. Wait for the
        # transient PENDING_UPDATE first: waiting for ACTIVE directly would
        # return immediately, without going through the failover.
        lb_waiters.wait_for_status(
            self.lb_client.show_loadbalancer, lb_id, 'provisioning_status',
            'PENDING_UPDATE', CONF.load_balancer.check_interval,
            CONF.load_balancer.check_timeout)
        self._wait_for_lb_active(lb_id, creation=True)

    def _assert_amphora_replaced(self, lb_id, stopped_amphora_id):
        amphorae = self.amphora_client.list_amphorae(
            query_params='loadbalancer_id=%s' % lb_id)
        self.assertEqual(2, len(amphorae))
        self.assertNotIn(
            stopped_amphora_id, [amphora['id'] for amphora in amphorae],
            'Octavia did not replace the stopped amphora %s' %
            stopped_amphora_id)

    @decorators.idempotent_id('c42a6b0d-75e9-4bcc-a5d8-50d603789b8f')
    def test_evpn_amphora_lb_failover(self):
        flavor = self._create_active_standby_flavor()

        # See _test_evpn_lb_tcp_traffic() for what it covers.
        lb, members = self._test_evpn_lb_tcp_traffic(flavor_id=flavor['id'])

        # Stop the active amphora and check that traffic is still forwarded,
        # through the other amphora (VRRP failover).
        stopped_1 = self._stop_master_amphora(
            lb['id'], lb['vip_address'], members)
        self._check_lb_traffic(lb['vip_address'], members)

        # Wait for Octavia to replace the stopped amphora. Before the load
        # balancer is ACTIVE again, Octavia reconfigures keepalived and
        # reloads the listeners on both amphorae. Depending on the
        # environment, the VIP then either stays on the original standby
        # (keepalived runs with "nopreempt") or moves to the replacement, so
        # check traffic again.
        self._wait_for_failover_done(lb['id'])
        self._assert_amphora_replaced(lb['id'], stopped_1['id'])
        self._check_lb_traffic(lb['vip_address'], members)

        # A second failover, against whichever amphora is master now (the
        # replacement or the original standby): also exercises a VRRP port
        # created after the load balancer.
        stopped_2 = self._stop_master_amphora(
            lb['id'], lb['vip_address'], members)
        self._check_lb_traffic(lb['vip_address'], members)
        self._wait_for_failover_done(lb['id'])
        self._assert_amphora_replaced(lb['id'], stopped_2['id'])
        self._check_lb_traffic(lb['vip_address'], members)
