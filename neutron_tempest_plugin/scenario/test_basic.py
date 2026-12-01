# Copyright 2016 Red Hat, Inc.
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
from oslo_log import log
from tempest.lib.common.utils import test_utils
from tempest.lib import decorators
from tempest.lib import exceptions as lib_exc
import testtools

from neutron_tempest_plugin.common import ssh
from neutron_tempest_plugin.common import utils
from neutron_tempest_plugin import config
from neutron_tempest_plugin.scenario import base

CONF = config.CONF
LOG = log.getLogger(__name__)


class NetworkBasicTest(base.BaseTempestTestCase):
    credentials = ['primary', 'admin']
    force_tenant_isolation = False

    # Default to ipv4.
    _ip_version = 4

    @decorators.idempotent_id('de07fe0a-e955-449e-b48b-8641c14cd52e')
    def test_basic_instance(self):
        self.setup_network_and_server()
        self.check_connectivity(self.fip['floating_ip_address'],
                                CONF.validation.image_ssh_user,
                                self.keypair['private_key'])

    def _setup_server_with_fip(self):
        """Create a VM with a FIP and return an SSH client to it."""
        self.setup_network_and_server()
        return ssh.Client(self.fip['floating_ip_address'],
                          CONF.validation.image_ssh_user,
                          pkey=self.keypair['private_key'])

    def _check_global_ip_icmp(self, server_ssh_client):
        """Ping the global IP from the VM."""
        self.check_remote_connectivity(
            server_ssh_client,
            CONF.neutron_plugin_options.global_ip_address,
            ping_count=1)

    def _check_global_ip_curl(self, server_ssh_client):
        """Send an HTTPS request (curl) to the global IP from the VM."""
        global_ip = CONF.neutron_plugin_options.global_ip_address
        if netaddr.valid_ipv6(global_ip):
            global_ip = '[%s]' % global_ip
        url = 'https://%s' % global_ip

        def _curl_global_ip():
            try:
                utils.curl_url_remote(server_ssh_client, url)
                return True
            except lib_exc.SSHExecCommandFailed:
                LOG.warning('Failed to reach %s via curl from %s.',
                            url, self.fip['floating_ip_address'])
                return False

        if not test_utils.call_until_true(
                _curl_global_ip, CONF.validation.ping_timeout, 1):
            self._log_console_output()
            self._log_local_network_status()
            self.fail('Global IP %s is not reachable via curl from the VM '
                      'with FIP %s' % (url, self.fip['floating_ip_address']))

    @testtools.skipUnless(
        CONF.neutron_plugin_options.global_ip_address,
        'Global IP address is not defined.')
    @decorators.idempotent_id('49609189-3a0e-43c7-832e-a7e114aad1c9')
    def test_connectivity_global_ip_from_vm_with_fip(self):
        """Reach the global IP from a VM with a FIP.

        The method is selected with ``[neutron_plugin_options]
        global_ip_connectivity_method``:

        * ``icmp`` (default): ping the global IP.
        * ``curl``: send an HTTPS request to the global IP (the certificate
          is not verified). Useful in environments where ICMP to the outside
          is filtered; the global IP must serve HTTPS on port 443. Tested
          with google (8.8.8.8) and cloudflare (1.1.1.1).
        """
        checks = {
            'icmp': self._check_global_ip_icmp,
            'curl': self._check_global_ip_curl,
        }
        method = CONF.neutron_plugin_options.global_ip_connectivity_method
        server_ssh_client = self._setup_server_with_fip()
        checks[method](server_ssh_client)
