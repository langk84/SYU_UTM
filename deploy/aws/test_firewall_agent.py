import importlib.util
import pathlib
import unittest
from unittest.mock import patch, Mock

spec = importlib.util.spec_from_file_location('collector', pathlib.Path(__file__).with_name('firewall-agent.py'))
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class CollectorTests(unittest.TestCase):
    def test_empty_policy_set_logs_normal_traffic_atomically(self):
        with patch.object(agent, 'run_iptables', return_value=Mock(stdout='-P INPUT ACCEPT\n')), patch.object(agent.subprocess, 'run') as run:
            agent.apply_policies([])
            self.assertEqual(run.call_count, 2)
            self.assertIn('--test', run.call_args_list[0].args[0])
            self.assertIn('SYUUTM|NONE|ACCEPT|', run.call_args.kwargs['input'])
            self.assertIn('"--limit" "1/second" "--limit-burst" "5"', run.call_args.kwargs['input'])
            self.assertIn('-I INPUT 1 -j SYU_UTM', run.call_args.kwargs['input'])
            self.assertIn('"--ctstate" "ESTABLISHED,RELATED"', run.call_args.kwargs['input'])
            reply_rule = next(line for line in run.call_args.kwargs['input'].splitlines()
                              if '"--ctstate" "ESTABLISHED,RELATED"' in line)
            self.assertNotIn('"LOG"', reply_rule)

    def test_policy_drop_is_before_established_connection_accept(self):
        with patch.object(agent, 'run_iptables', return_value=Mock(stdout='-P INPUT ACCEPT\n')), patch.object(agent.subprocess, 'run') as run:
            agent.apply_policies([{
                'id': 'FW-001', 'type': 'BLACKLIST', 'protocol': 'ANY',
                'sourceIps': ['198.51.100.20'], 'managedBy': 'MANUAL'
            }])
            rules = run.call_args.kwargs['input'].splitlines()
            drop = next(index for index, line in enumerate(rules) if '"-j" "DROP"' in line)
            established = next(index for index, line in enumerate(rules) if '"--ctstate" "ESTABLISHED,RELATED"' in line)
            self.assertLess(drop, established)
            self.assertNotIn("'SYUUTM", run.call_args.kwargs['input'])

    def test_normal_logging_can_be_disabled(self):
        with patch.object(agent, 'NORMAL_LOGS_PER_SECOND', 0), \
                patch.object(agent, 'run_iptables', return_value=Mock(stdout='-P INPUT ACCEPT\n')), \
                patch.object(agent.subprocess, 'run') as run:
            agent.apply_policies([])
            self.assertNotIn('SYUUTM|NONE|ACCEPT|', run.call_args.kwargs['input'])

    def test_icmp_port_is_rejected(self):
        with self.assertRaises(ValueError):
            agent.policy_rules({'id': 'FW-001', 'type': 'BLACKLIST',
                                'protocol': 'ICMP', 'sourcePortValues': ['80']})

    def test_invalid_policy_does_not_touch_live_rules(self):
        with patch.object(agent, 'run_iptables', return_value=Mock(stdout='-P INPUT ACCEPT\n')), patch.object(agent.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                agent.apply_policies([{'id': 'bad', 'type': 'BLACKLIST'}])
            run.assert_not_called()

    def test_unrelated_rules_are_preserved(self):
        with patch.object(agent, 'run_iptables', return_value=Mock(stdout='-P INPUT DROP\n')), patch.object(agent.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                agent.apply_policies([])
            run.assert_not_called()

    def test_default_log_has_no_related_policy(self):
        with patch.object(agent, 'api') as api:
            agent.send_log('SYUUTM|NONE|ACCEPT| SRC=49.166.253.151 DST=10.77.15.67 PROTO=TCP SPT=12345 DPT=443')
            event = api.call_args.args[2]
            self.assertEqual(event['policyCode'], '')
            self.assertEqual(event['destinationIp'], '10.77.15.67')

    def test_edr_block_keeps_only_control_port_open(self):
        rules = agent.policy_rules({
            'id': 'FW-100', 'type': 'BLACKLIST', 'protocol': 'ANY',
            'sourceIps': ['198.51.100.25'], 'managedBy': 'EDR'
        })
        self.assertEqual(rules[0], [
            '-A', 'SYU_UTM', '-s', '198.51.100.25/32', '-p', 'tcp',
            '--dport', '8443', '-j', 'ACCEPT'
        ])
        self.assertEqual(rules[-1][-2:], ['-j', 'DROP'])

    def test_edr_block_accepts_multiple_endpoint_ips_in_one_policy(self):
        rules = agent.policy_rules({
            'id': 'FW-102', 'type': 'BLACKLIST', 'protocol': 'ANY',
            'sourceIps': ['198.51.100.25', '198.51.100.26'], 'managedBy': 'EDR'
        })
        self.assertEqual(sum('8443' in rule for rule in rules), 2)
        self.assertEqual(sum(rule[-2:] == ['-j', 'DROP'] for rule in rules), 2)

    def test_manual_policy_combines_multiple_source_and_destination_ips(self):
        rules = agent.policy_rules({
            'id': 'FW-103', 'type': 'BLACKLIST', 'protocol': 'ANY',
            'sourceIps': ['198.51.100.25', '198.51.100.26'],
            'destinationIps': ['10.0.0.10', '10.0.0.11'], 'managedBy': 'MANUAL'
        })
        self.assertEqual(sum(rule[-2:] == ['-j', 'DROP'] for rule in rules), 4)

    def test_endpoint_ports_stay_paired_with_their_ips(self):
        rules = agent.policy_rules({
            'id': 'FW-104', 'type': 'BLACKLIST', 'protocol': 'TCP',
            'sourceIps': ['198.51.100.25', '198.51.100.26'], 'sourcePortValues': ['8080', '8443'],
            'destinationIps': ['10.0.0.10'], 'destinationPortValues': ['443'], 'managedBy': 'MANUAL'
        })
        drops = [rule for rule in rules if rule[-2:] == ['-j', 'DROP']]
        self.assertEqual(len(drops), 2)
        self.assertTrue(any('198.51.100.25/32' in rule and '8080' in rule for rule in drops))
        self.assertTrue(any('198.51.100.26/32' in rule and '8443' in rule for rule in drops))

    def test_manual_block_does_not_open_control_port(self):
        rules = agent.policy_rules({
            'id': 'FW-101', 'type': 'BLACKLIST', 'protocol': 'ANY',
            'sourceIps': ['198.51.100.26'], 'managedBy': 'MANUAL'
        })
        self.assertFalse(any('--dport' in rule and '8443' in rule for rule in rules))

    def test_wildcard_port_does_not_shift_the_next_endpoint_port(self):
        rules = agent.policy_rules({
            'id': 'FW-105', 'type': 'BLACKLIST', 'protocol': 'TCP',
            'sourceIps': ['198.51.100.1', '198.51.100.2'], 'sourcePortValues': [None, '443']
        })
        drops = [rule for rule in rules if rule[-2:] == ['-j', 'DROP']]
        self.assertNotIn('--sport', drops[0])
        self.assertEqual(drops[1][drops[1].index('--sport') + 1], '443')


if __name__ == '__main__':
    unittest.main()
