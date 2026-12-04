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

import netaddr
from neutron_lib import constants
from tempest.common import compute
from tempest.lib.common.utils import data_utils
from tempest.lib import decorators

from neutron_tempest_plugin.common import utils
from neutron_tempest_plugin import config
from neutron_tempest_plugin.scenario import test_evpn


CONF = config.CONF

LB_PROTOCOL = 'TCP'
LB_ALGORITHM = 'SOURCE_IP_PORT'

# Avoid failures when octavia_tempest_plugin is not available (same approach
# as designate_tempest_plugin in test_dns_integration.py)
try:
    lb_waiters = importlib.import_module(
        'octavia_tempest_plugin.tests.waiters')
except ImportError:
    lb_waiters = None


class NetworkEvpnOvnLbTest(test_evpn.EvpnScenarioBase):
    LISTENER_PORT = 80
    MEMBER_PORT = 8080
    NUM_MEMBERS = 2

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
        if CONF.load_balancer.provider != 'ovn':
            raise cls.skipException('Octavia OVN provider is required')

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

    def _create_ovn_lb(self):
        lb = self.lb_client.create_loadbalancer(
            name=data_utils.rand_name('evpn-lb'),
            provider=CONF.load_balancer.provider,
            vip_subnet_id=self.subnet['id'])
        # Registered after the servers, so the load balancer is deleted
        # first (LIFO), and the VIP port is gone before the subnet is removed.
        self.addCleanup(
            self.lb_client.cleanup_loadbalancer, lb['id'], cascade=True)
        return self._wait_for_lb_active(lb['id'], creation=True)

    def _create_pool_and_members(self, lb_id, members):
        """Create the listener, its pool and the pool members."""
        listener = self.listener_client.create_listener(
            protocol=LB_PROTOCOL,
            protocol_port=self.LISTENER_PORT,
            loadbalancer_id=lb_id,
            name=data_utils.rand_name('evpn-lb-listener'))
        self._wait_for_lb_active(lb_id)
        pool = self.pool_client.create_pool(
            protocol=LB_PROTOCOL,
            lb_algorithm=LB_ALGORITHM,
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
        # OVN spreads connections with a hash of the source IP and port, so
        # the amount of requests per member is not balanced. Check that every
        # member answers at least once instead.
        expected = {member['name'] for member in members}
        seen = set()

        def _all_members_answered():
            output = self.evpn_tcp_request(vip, self.LISTENER_PORT)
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

    def _test_evpn_lb_tcp_traffic(self):
        """Create a load balancer and check traffic through its VIP.

        The EVPN router, network and subnet are created by the fixture's
        resource_setup(). This covers the rest of the scenario:
        - create the member VMs and their backends,
        - create the load balancer, with its VIP on the EVPN subnet,
        - create a listener and pool, and add the members to it,
        - send requests to the VIP and check every member answers.

        Returns the created load balancer and members, so that callers
        needing more steps do not have to create their own.
        """
        members = self._create_members()
        lb = self._create_ovn_lb()
        self.assertEqual(CONF.load_balancer.provider, lb['provider'])
        self.assertIn(netaddr.IPAddress(lb['vip_address']),
                      netaddr.IPNetwork(self.subnet['cidr']))
        self._create_pool_and_members(lb['id'], members)
        self._check_lb_traffic(lb['vip_address'], members)
        return lb, members

    @decorators.idempotent_id('95b6b569-3cbd-4bc4-8892-cf6f74deb06b')
    def test_evpn_ovn_lb_tcp_traffic(self):
        self._test_evpn_lb_tcp_traffic()
