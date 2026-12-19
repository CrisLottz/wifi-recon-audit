import json
import unittest
from unittest import mock

from wifirecon import oui, report, net, fingerprint, cameras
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


class TestCameras(unittest.TestCase):
    def test_classify_rtsp_is_likely(self):
        score, vendor = cameras._classify([554])
        self.assertGreaterEqual(score, cameras.LIKELY_THRESHOLD)
        self.assertEqual(vendor, "")

    def test_classify_dahua_port_names_vendor(self):
        score, vendor = cameras._classify([37777, 554])
        self.assertEqual(vendor, "Dahua")
        self.assertGreaterEqual(score, cameras.LIKELY_THRESHOLD)

    def test_classify_lone_http_not_camera(self):
        score, _ = cameras._classify([80])
        self.assertLess(score, cameras.LIKELY_THRESHOLD)
        self.assertEqual(score, 0)

    def test_classify_onvif_boosts(self):
        score, _ = cameras._classify([80], onvif=True)
        self.assertGreaterEqual(score, cameras.LIKELY_THRESHOLD)

    def test_scan_ports_filters_closed(self):
        with mock.patch.object(cameras, "check_port",
                               side_effect=lambda ip, p, timeout=1.0: p == 554):
            self.assertEqual(cameras.scan_ports("1.2.3.4"), [554])

    def test_hunt_labels_camera(self):
        hosts = [Host(ip="192.168.1.50", mac="40:16:3b:aa:bb:cc")]
        with mock.patch.object(cameras, "scan_ports", return_value=[554, 8000]), \
             mock.patch.object(cameras, "ws_discovery", return_value={}), \
             mock.patch.object(cameras, "rtsp_options", return_value=set()):
            out, note = cameras.hunt(hosts, scope="192.168.1.0/24")
        self.assertIn("camera (likely)", out[0].labels)
        self.assertEqual(out[0].open_ports, [554, 8000])


class TestRtspFingerprint(unittest.TestCase):
    # the real header a Yoosee/Gwell camera sends — note the missing space
    # before USER_CMD_SET, which the parser must tolerate.
    YOOSEE = ("RTSP/1.0 405 Method Not Allowed\r\nCSeq: 1\r\n"
              "Allow: OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY, PAUSE, "
              "GET_PARAMETER, SET_PARAMETER,USER_CMD_SET\r\n\r\n")
    STANDARD = ("RTSP/1.0 200 OK\r\nCSeq: 1\r\n"
                "Allow: OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY, PAUSE\r\n\r\n")

    def test_parse_allow_tolerates_missing_space(self):
        methods = cameras.parse_allow(self.YOOSEE)
        self.assertIn("USER_CMD_SET", methods)
        self.assertIn("DESCRIBE", methods)

    def test_parse_allow_no_header(self):
        self.assertEqual(cameras.parse_allow("RTSP/1.0 200 OK\r\n\r\n"), set())

    def test_rtsp_family_detects_yoosee(self):
        self.assertEqual(cameras.rtsp_family(cameras.parse_allow(self.YOOSEE)),
                         "Yoosee/Gwell family")

    def test_rtsp_family_none_for_standard(self):
        self.assertEqual(cameras.rtsp_family(cameras.parse_allow(self.STANDARD)), "")

    def test_hunt_labels_yoosee_from_rtsp(self):
        # a lone RTSP port scores 3 on its own; the point here is the family
        # label and that the fingerprint runs. Camera has only 554 open.
        hosts = [Host(ip="192.168.0.20", mac="fc:23:cd:6b:8a:fb")]
        with mock.patch.object(cameras, "scan_ports", return_value=[554]), \
             mock.patch.object(cameras, "ws_discovery", return_value={}), \
             mock.patch.object(cameras, "rtsp_options",
                               return_value={"USER_CMD_SET", "DESCRIBE"}):
            out, note = cameras.hunt(hosts, scope="192.168.0.0/24")
        self.assertIn("IP camera (Yoosee/Gwell family)", out[0].labels)
        self.assertIn("camera (likely)", out[0].labels)

    def test_hunt_rtsp_disabled_skips_fingerprint(self):
        hosts = [Host(ip="192.168.0.20", mac="fc:23:cd:6b:8a:fb")]
        with mock.patch.object(cameras, "scan_ports", return_value=[554]), \
             mock.patch.object(cameras, "ws_discovery", return_value={}), \
             mock.patch.object(cameras, "rtsp_options") as rtsp:
            out, note = cameras.hunt(hosts, scope="192.168.0.0/24", rtsp=False)
        rtsp.assert_not_called()
        self.assertNotIn("IP camera (Yoosee/Gwell family)", out[0].labels)


class TestReportPorts(unittest.TestCase):
    def test_ports_column_appears(self):
        hosts = [Host(ip="192.168.1.50", mac="x", open_ports=[554],
                      labels=["camera (likely)"])]
        md = report.to_markdown(hosts, scope="s", method="m")
        self.assertIn("Open ports", md)
        self.assertIn("554", md)


class TestFingerprint(unittest.TestCase):
    def test_infer_camera_from_server(self):
        dtype, label = fingerprint.infer_device("Hikvision-Webs", "", "")
        self.assertIn("Hikvision", dtype)
        self.assertEqual(label, "camera?")

    def test_infer_chromecast_no_label(self):
        dtype, label = fingerprint.infer_device("", "_googlecast._tcp.local.")
        self.assertEqual(dtype, "Chromecast / Google")
        self.assertEqual(label, "")

    def test_infer_unknown(self):
        self.assertEqual(fingerprint.infer_device("something random"), ("", ""))

    def test_parse_headers(self):
        raw = b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 Hikvision\r\nST: ssdp:all\r\n\r\n"
        h = fingerprint._parse_headers(raw)
        self.assertEqual(h["st"], "ssdp:all")
        self.assertIn("hikvision", h["server"].lower())

    def test_apply_dedupes(self):
        host = Host(ip="1.1.1.1", mac="x")
        fingerprint._apply(host, "IP camera (Dahua)", "camera?")
        fingerprint._apply(host, "IP camera (Dahua)", "camera?")
        self.assertEqual(host.labels, ["IP camera (Dahua)", "camera?"])


if __name__ == "__main__":
    unittest.main()
