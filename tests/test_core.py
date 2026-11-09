import json
import unittest
from unittest import mock

from wifirecon import oui, report, net
from wifirecon.discovery import Host, _normalize_mac, arp_table


class TestOui(unittest.TestCase):
    def test_known_vendor(self):
        self.assertEqual(oui.vendor("40:16:3B:11:22:33"), "Hikvision")

    def test_randomized_mac_flagged(self):
        # 0x02 has the locally-administered bit set.
        self.assertEqual(oui.vendor("02:11:22:33:44:55"), "(randomized MAC)")

    def test_unknown_returns_blank(self):
        self.assertEqual(oui.vendor("08:00:27:00:00:01"), "")

    def test_short_mac(self):
        self.assertEqual(oui.vendor("40:16"), "")


class TestMac(unittest.TestCase):
    def test_normalize_dashes_and_case(self):
        self.assertEqual(_normalize_mac("40-16-3B-AA-BB-CC"), "40:16:3b:aa:bb:cc")

    def test_pads_octets(self):
        self.assertEqual(_normalize_mac("4:16:3b:a:bb:c"), "04:16:3b:0a:bb:0c")


class TestArpTable(unittest.TestCase):
    WINDOWS = "  192.168.1.10        40-16-3b-aa-bb-cc     dynamic\n"
    LINUX = "camera (192.168.1.11) at 3c:52:82:aa:bb:cc [ether] on wlan0\n"

    def _run(self, text):
        with mock.patch("subprocess.run") as r:
            r.return_value = mock.Mock(stdout=text)
            return arp_table()

    def test_parses_windows(self):
        hosts = self._run(self.WINDOWS)
        self.assertEqual(hosts[0].ip, "192.168.1.10")
        self.assertEqual(hosts[0].vendor, "Hikvision")

    def test_parses_linux(self):
        hosts = self._run(self.LINUX)
        self.assertEqual(hosts[0].mac, "3c:52:82:aa:bb:cc")
        self.assertEqual(hosts[0].vendor, "Hangzhou Dahua")

    def test_skips_broadcast(self):
        self.assertEqual(self._run("  10.0.0.1  ff-ff-ff-ff-ff-ff  static\n"), [])


class TestReport(unittest.TestCase):
    def setUp(self):
        self.hosts = [
            Host(ip="192.168.1.20", mac="40:16:3b:aa:bb:cc", vendor="Hikvision",
                 labels=["camera?"]),
            Host(ip="192.168.1.2", mac="b8:27:eb:11:22:33", vendor="Raspberry Pi"),
        ]

    def test_markdown_sorted_by_ip(self):
        md = report.to_markdown(self.hosts, scope="192.168.1.0/24", method="arp-table")
        self.assertIn("| 192.168.1.2 |", md)
        # .2 must appear before .20
        self.assertLess(md.index("192.168.1.2 |"), md.index("192.168.1.20 |"))

    def test_json_roundtrip(self):
        data = json.loads(report.to_json(self.hosts, scope="x", method="y"))
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["hosts"][0]["ip"], "192.168.1.2")


class TestNet(unittest.TestCase):
    def test_hosts_count(self):
        self.assertEqual(len(net.hosts("192.168.1.0/30")), 2)


if __name__ == "__main__":
    unittest.main()
