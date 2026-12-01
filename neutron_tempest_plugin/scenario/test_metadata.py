# Copyright 2020 Ericsson Software Technology
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

import base64
import collections
import textwrap
import time

from neutron_lib import constants as nlib_const
from oslo_log import log as logging
from tempest.common import utils
from tempest.lib.common.utils import data_utils
from tempest.lib import decorators
from tempest.lib import exceptions
import testtools

from neutron_tempest_plugin.common import ssh
from neutron_tempest_plugin import config
from neutron_tempest_plugin.scenario import base

LOG = logging.getLogger(__name__)
CONF = config.CONF

Server = collections.namedtuple(
    'Server', ['floating_ip', 'server', 'ssh_client'])

QUERY_MSG = 'Queried the metadata service over IPv6'
SUCCESS_MSG = 'Metadata service responded successfully over IPv6'


class MetadataTest(base.BaseTempestTestCase):

    """Test metadata access over IPv6 project subnet.

    Please note that there is metadata over IPv4 test coverage in tempest:

    tempest.scenario.test_server_basic_ops\
        .TestServerBasicOps.test_server_basic_ops
    """

    credentials = ['primary', 'admin']
    force_tenant_isolation = False

    @classmethod
    def skip_checks(cls):
        super().skip_checks()
        if not utils.is_network_feature_enabled('ipv6_metadata'):
            raise cls.skipException("Metadata over IPv6 is not enabled")

    @classmethod
    def resource_setup(cls):
        super().resource_setup()
        cls.rand_name = data_utils.rand_name(
            cls.__name__.rsplit('.', 1)[-1])
        cls.reserve_external_subnet_cidrs()
        cls.network = cls.create_network(name=cls.rand_name)
        cls.subnet_v4 = cls.create_subnet(
            network=cls.network, name=cls.rand_name)
        cls.subnet_v6 = cls.create_subnet(
            network=cls.network, name=cls.rand_name, ip_version=6)
        cls.router = cls.create_router_by_client()
        cls.create_router_interface(cls.router['id'], cls.subnet_v4['id'])
        cls.create_router_interface(cls.router['id'], cls.subnet_v6['id'])
        cls.keypair = cls.create_keypair(name=cls.rand_name)
        cls.security_group = cls.create_security_group(name=cls.rand_name)
        cls.create_loginable_secgroup_rule(cls.security_group['id'])

    def _create_server_with_network(self, network, use_advanced_image=False):
        port = self._create_server_port(network=network)
        floating_ip = self.create_floatingip(port=port)
        ssh_client = self._create_ssh_client(
            floating_ip=floating_ip, use_advanced_image=use_advanced_image)
        server = self._create_server(port=port,
                                     use_advanced_image=use_advanced_image)
        return Server(
            floating_ip=floating_ip, server=server, ssh_client=ssh_client)

    def _create_server_port(self, network=None, **params):
        network = network or self.network
        return self.create_port(network=network, name=self.rand_name,
                                security_groups=[self.security_group['id']],
                                **params)

    def _create_server(self, port=None, network_id=None,
                       use_advanced_image=False, **params):
        if use_advanced_image:
            flavor_ref = CONF.neutron_plugin_options.advanced_image_flavor_ref
            image_ref = CONF.neutron_plugin_options.advanced_image_ref
        else:
            flavor_ref = CONF.compute.flavor_ref
            image_ref = CONF.compute.image_ref
        if port:
            networks = [{'port': port['id']}]
        else:
            networks = [{'uuid': network_id}]
        return self.create_server(flavor_ref=flavor_ref,
                                  image_ref=image_ref,
                                  key_name=self.keypair['name'],
                                  networks=networks,
                                  **params)['server']

    def _get_metadata_query_script(self):
        metadata_url = ('http://[%s%%25$(ip -6 -br address show scope link '
                        'up | head -1 | cut -d \' \' -f1)]/openstack/'
                        % nlib_const.METADATA_V6_IP)
        script = textwrap.dedent('''\
            #!/bin/bash -x
            ip -6 addr show
            ip -6 route show
            # 30 seconds loop to check for DAD issues.
            dad_end=$(($(date +%%s) + 30))
            while [ $(date +%%s) -lt $dad_end ]; do
                iface=$(ip -6 -br address show scope link up | head -1 | \
                    cut -d ' ' -f1)
                if [ -z "$iface" ]; then
                    iface=$(ip -o link show | awk -F': ' '{print $2}' | \
                        grep -v lo | head -1)
                fi
                if [ -n "$iface" ]; then
                    if ip -6 addr show dev "$iface" scope link 2>/dev/null | \
                            grep -qE 'tentative|dadfailed' || \
                            dmesg | grep -qi \
                                "duplicate address.*${iface}"; then
                        echo "DAD issue on ${iface}, bouncing interface"
                        ip link set "$iface" down
                        sleep 1
                        ip link set "$iface" up
                    fi
                fi
                sleep 5
            done
            # 15 seconds loop to retrieve the metadata.
            end=$(($(date +%%s) + 15))
            while [ $(date +%%s) -lt $end ]; do
                output=$(curl -s -o /dev/stdout -w "\\n%%{http_code}" \
            "%(url)s" 2>&1)
                rc=$?
                if [ $rc -eq 0 ]; then
                    http_code=$(echo "$output" | tail -1)
                    if [ "$http_code" = "200" ]; then
                        echo "$output" | head -n -1
                        echo %(success_msg)s
                        echo %(msg)s
                        dmesg | grep -i -E "ipv6|dad|link|eth|ens"
                        exit 0
                    fi
                fi
                sleep 2
            done
            echo "ERROR: curl failed after 30s (rc=$rc, output=$output)"
            echo %(msg)s
            dmesg | grep -i -E "ipv6|dad|link|eth|ens"
        ''') % {'url': metadata_url, 'msg': QUERY_MSG,
                'success_msg': SUCCESS_MSG}
        script_b64 = base64.b64encode(script.lstrip().encode('utf8'))
        return {'user_data': script_b64}

    def _wait_for_metadata_query_msg(self, vm):
        timeout = 300
        start_time = int(time.time())
        while int(time.time()) - start_time < timeout:
            console_output = self.os_primary.servers_client.get_console_output(
                vm['id'])['output']
            if QUERY_MSG in console_output:
                return console_output
            time.sleep(30)
        self.fail('Failed to find metadata query message in console log %s' %
                  console_output)

    def _create_ssh_client(self, floating_ip, use_advanced_image=False):
        if use_advanced_image:
            username = CONF.neutron_plugin_options.advanced_image_ssh_user
        else:
            username = CONF.validation.image_ssh_user
        return ssh.Client(host=floating_ip['floating_ip_address'],
                          username=username,
                          pkey=self.keypair['private_key'])

    def _assert_has_ssh_connectivity(self, ssh_client):
        ssh_client.exec_command('true')

    def _get_primary_interface(self, ssh_client):
        out = ssh_client.exec_command(
            "ip -6 -br address show scope link up | head -1 | cut -d ' ' -f1")
        interface = out.strip()
        if not interface:
            self.fail(
                'Could not find a single interface '
                'with an IPv6 link-local address.')
        return interface

    @testtools.skipUnless(
        CONF.neutron_plugin_options.advanced_image_ref or
        CONF.neutron_plugin_options.default_image_is_advanced,
        'Advanced image is required to run this test.')
    @decorators.idempotent_id('e680949a-f1cc-11ea-b49a-cba39bbbe5ad')
    def test_metadata_routed(self):
        use_advanced_image = (
            not CONF.neutron_plugin_options.default_image_is_advanced)

        vm = self._create_server_with_network(
            self.network, use_advanced_image=use_advanced_image)
        self.wait_for_server_active(server=vm.server)
        self.wait_for_guest_os_ready(vm.server)
        self.check_connectivity(ssh_client=vm.ssh_client)
        interface = self._get_primary_interface(vm.ssh_client)

        try:
            out = vm.ssh_client.exec_command(
                'curl http://[%(address)s%%25%(interface)s]/' % {
                    'address': nlib_const.METADATA_V6_IP,
                    'interface': interface})
            self.assertIn('latest', out)

            out = vm.ssh_client.exec_command(
                'curl http://[%(address)s%%25%(interface)s]/openstack/' % {
                    'address': nlib_const.METADATA_V6_IP,
                    'interface': interface})
            self.assertIn('latest', out)
        except exceptions.SSHExecCommandFailed:
            self._log_console_output()
            self._log_local_network_status()

    @testtools.skipUnless(
        CONF.neutron_plugin_options.advanced_image_ref or
        CONF.neutron_plugin_options.default_image_is_advanced,
        'Advanced image is required to run this test.')
    @decorators.idempotent_id('7542892a-d132-471c-addb-172dcf888ff6')
    def test_metadata_ipv6_only_network(self):
        ipv6_network = self.create_network()
        ipv6_subnet = self.create_subnet(network=ipv6_network, ip_version=6,
                                         ipv6_ra_mode="slaac",
                                         ipv6_address_mode="slaac")
        self.create_router_interface(self.router['id'], ipv6_subnet['id'])
        use_advanced_image = (
            not CONF.neutron_plugin_options.default_image_is_advanced)
        params = self._get_metadata_query_script()
        params['config_drive'] = True
        vm = self._create_server(
            network_id=ipv6_network['id'],
            use_advanced_image=use_advanced_image, **params)
        self.wait_for_server_active(server=vm)
        self.wait_for_guest_os_ready(vm)
        console_output = self._wait_for_metadata_query_msg(vm)
        # Console output is interleaved with other boot logs, so look for a
        # marker printed only on a successful response instead of a position.
        self.assertIn(SUCCESS_MSG, console_output)
