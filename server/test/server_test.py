"""Unit tests, plus real traffic through real firewall rules in separate network namespaces (needs root)."""
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import subprocess
import time
import unittest

PATH = pathlib.Path(__file__).parent.parent / "atrwall-server"
loader = importlib.machinery.SourceFileLoader("atrwall_server", str(PATH))
server = importlib.util.module_from_spec(importlib.util.spec_from_loader("atrwall_server", loader))
loader.exec_module(server)


def config(**changes):
    return server.parse_config({"inbound": [{"port": 443, "from": ["any"]}, {"port": 22, "from": ["10.9.0.2/32"]}], **changes})


class ConfigTest(unittest.TestCase):
    def test_example_is_valid(self):
        server.parse_config(json.loads((PATH.parent / "server.example.json").read_text()))

    def test_mistakes_are_refused(self):
        for bad in (
            {"inbond": []}, {"inbound": [{"port": 22}]}, {"inbound": [{"port": 22, "from": []}]}, {"inbound": [{"port": 22, "from": "any"}]},
            {"inbound": [{"port": 0, "from": ["any"]}]}, {"inbound": [{"port": "9-1", "from": ["any"]}]}, {"inbound": [{"port": True, "from": ["any"]}]},
            {"inbound": [{"port": 1, "from": ["10.0.0.1/8"]}]}, {"inbound": [{"port": 1, "from": ["x; drop"]}]},
            {"inbound": [{"port": 1, "protocol": "icmp", "from": ["any"]}]}, {"trusted_interfaces": ['a" accept #']},
            {"ssh": {"harden": "no"}}, {"ssh": {"hardn": True}}, {"metadata_containers": "false"}, {"outbound_tcp_ports": ["http"]},
        ):
            with self.assertRaises(server.Problem, msg=str(bad)):
                server.parse_config(bad)

    def test_who_would_be_locked_out(self):
        settings = config(inbound=[{"port": 22, "from": ["google-iap", "10.0.0.0/8"]}])
        for address, expected in (("35.235.240.9", True), ("10.1.1.1", True), ("::ffff:10.1.1.1", True), ("8.8.8.8", False), ("2001:db8::1", False), ("::1", True)):
            self.assertEqual(server.is_allowed(settings, 22, address), expected, address)
        self.assertFalse(server.is_allowed(settings, 443, "10.1.1.1"))

    def test_ssh_options(self):
        self.assertIn("AllowTcpForwarding no", server.ssh_text(config()))
        relaxed = server.ssh_text(config(ssh={"allow_tunnels": True, "two_factor": True}))
        self.assertNotIn("AllowTcpForwarding", relaxed)
        self.assertNotIn("KbdInteractive", relaxed)
        self.assertIn("PasswordAuthentication no", relaxed)


def sh(command, check=True):
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(result.stderr)
    return result


LISTEN = """
import socket, threading, sys
def serve(address, port):
    s = socket.create_server((address, port), family=socket.AF_INET6 if ":" in address else socket.AF_INET)
    while True: s.accept()[0].close()
for item in sys.argv[1:]:
    address, port = item.rsplit("-", 1)
    threading.Thread(target=serve, args=(address, int(port))).start()
"""


@unittest.skipUnless(os.geteuid() == 0, "needs root")
class TrafficTest(unittest.TestCase):
    """client (10.9.0.2, also plays the metadata service) -- server (10.9.0.1) -- docker0 -- container (172.30.0.2)"""

    @classmethod
    def setUpClass(cls):
        cls.programs = []
        cls.addClassCleanup(cls.clean)
        cls.clean()
        sh("""set -e
        for n in awc aws awd; do ip netns add $n; ip -n $n link set lo up; done
        ip link add eth0 netns aws type veth peer name eth0 netns awc
        ip -n aws addr add 10.9.0.1/24 dev eth0; ip -n aws link set eth0 up
        ip -n awc addr add 10.9.0.2/24 dev eth0; ip -n awc addr add 10.9.0.3/24 dev eth0
        ip -n awc addr add 169.254.169.254/32 dev eth0; ip -n awc link set eth0 up
        ip -n aws route add 169.254.169.254 dev eth0
        ip link add docker0 netns aws type veth peer name eth0 netns awd
        ip -n aws addr add 172.30.0.1/24 dev docker0; ip -n aws link set docker0 up; ip -n awd addr add 172.30.0.2/24 dev eth0; ip -n awd link set eth0 up
        ip -n awd route add default via 172.30.0.1; ip -n awc route add 172.30.0.0/24 via 10.9.0.1
        ip netns exec aws sysctl -qw net.ipv4.ip_forward=1
        ip netns exec aws nft 'add table ip docker'
        ip netns exec aws nft 'add chain ip docker pre { type nat hook prerouting priority -100; }'
        ip netns exec aws nft 'add chain ip docker post { type nat hook postrouting priority 100; }'
        ip netns exec aws nft 'add rule ip docker pre iifname "eth0" tcp dport 8080 dnat to 172.30.0.2:80'
        ip netns exec aws nft 'add rule ip docker post oifname "eth0" ip saddr 172.30.0.0/24 masquerade'
        """)
        cls.ipv6 = os.path.exists("/proc/net/if_inet6")
        if cls.ipv6:
            sh("ip -n aws addr add fd09::1/64 dev eth0 nodad && ip -n awc addr add fd09::2/64 dev eth0 nodad")
        elif os.environ.get("CI"):
            raise RuntimeError("CI must test IPv6")
        for namespace, addresses in (
            ("aws", "10.9.0.1-22 10.9.0.1-443 10.9.0.1-5432 127.0.0.1-6379" + (" fd09::1-443 fd09::1-5432" if cls.ipv6 else "")),
            ("awd", "172.30.0.2-80"),
            ("awc", "10.9.0.2-443 10.9.0.2-4444 169.254.169.254-80 169.254.169.254-53"),
        ):
            cls.programs.append(subprocess.Popen(["ip", "netns", "exec", namespace, "python3", "-c", LISTEN, *addresses.split()]))
        time.sleep(1.5)

    @classmethod
    def clean(cls):
        for program in cls.programs:
            program.kill()
            program.wait()
        for namespace in ("awc", "aws", "awd"):
            sh(f"ip netns del {namespace}", check=False)

    def load(self, **changes):
        rules = server.firewall_text(config(**changes), [0])
        subprocess.run(["ip", "netns", "exec", "aws", "nft", "-f", "-"], input=rules, text=True, check=True)

    def reaches(self, namespace, address, port, source=None, user=None):
        run_as = f"setpriv --reuid {user} --clear-groups " if user else ""
        bind = f"-s {source} " if source else ""
        return sh(f"ip netns exec {namespace} {run_as}nc -z -w 1 {bind}{address} {port}", check=False).returncode == 0

    def test_inbound(self):
        sh("ip netns exec aws nft delete table inet atrwall", check=False)
        self.assertTrue(self.reaches("awc", "10.9.0.1", 5432), "the test network itself must work")
        self.assertTrue(self.reaches("awc", "10.9.0.1", 8080), "the test network itself must work")
        self.assertTrue(self.reaches("awc", "172.30.0.2", 80), "the test network itself must work")
        self.load()
        self.assertTrue(self.reaches("awc", "10.9.0.1", 443))
        self.assertFalse(self.reaches("awc", "10.9.0.1", 5432))
        if self.ipv6:
            self.assertTrue(self.reaches("awc", "fd09::1", 443))
            self.assertFalse(self.reaches("awc", "fd09::1", 5432))
        self.assertTrue(self.reaches("awc", "10.9.0.1", 22, source="10.9.0.2"))
        self.assertFalse(self.reaches("awc", "10.9.0.1", 22, source="10.9.0.3"))
        self.assertTrue(self.reaches("aws", "127.0.0.1", 6379))

    def test_published_container_ports(self):
        self.load()
        self.assertFalse(self.reaches("awc", "10.9.0.1", 8080), "Docker's published ports must not bypass the firewall")
        self.assertFalse(self.reaches("awc", "172.30.0.2", 80), "nor may direct routing to the container")
        self.load(inbound=[{"port": 8080, "from": ["any"]}])
        self.assertTrue(self.reaches("awc", "10.9.0.1", 8080))
        self.assertTrue(self.reaches("awd", "10.9.0.2", 443), "containers can still connect out")

    def test_only_root_reaches_cloud_credentials(self):
        self.load()
        self.assertTrue(self.reaches("aws", "169.254.169.254", 80))
        self.assertFalse(self.reaches("aws", "169.254.169.254", 80, user=65534))
        self.assertTrue(self.reaches("aws", "169.254.169.254", 53, user=65534), "Google Cloud serves DNS there")
        self.assertFalse(self.reaches("awd", "169.254.169.254", 80))
        self.load(metadata_containers=True)
        self.assertTrue(self.reaches("awd", "169.254.169.254", 80))
        self.assertFalse(self.reaches("aws", "169.254.169.254", 80, user=65534))

    def test_outbound_ports(self):
        self.load()
        self.assertTrue(self.reaches("aws", "10.9.0.2", 4444, user=65534))
        self.load(outbound_tcp_ports=[443])
        for namespace in ("aws", "awd"):
            self.assertTrue(self.reaches(namespace, "10.9.0.2", 443))
            self.assertFalse(self.reaches(namespace, "10.9.0.2", 4444))
        self.assertTrue(self.reaches("awc", "10.9.0.1", 443), "replies to visitors are not outbound calls")
        self.assertTrue(self.reaches("aws", "169.254.169.254", 80))
        self.assertFalse(self.reaches("aws", "169.254.169.254", 80, user=65534))
        self.assertFalse(self.reaches("awd", "169.254.169.254", 80))
        self.load(outbound_tcp_ports=[])
        self.assertFalse(self.reaches("aws", "10.9.0.2", 443))


if __name__ == "__main__":
    unittest.main()
