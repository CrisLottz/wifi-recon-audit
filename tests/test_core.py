import argparse
import json
import os
import tempfile
import unittest
from unittest import mock

from wifirecon import oui, report, net, fingerprint, cameras, yoosee, audit, rssi
from wifirecon import webgui, egress, watch, assessment, harden, cli, identify
from wifirecon.discovery import Host, _normalize_mac, arp_table


class _FakePkt:
    """Stand-in for a scapy frame: just the attributes rssi.py reads."""
    def __init__(self, dBm_AntSignal=None, addr1=None, addr2=None, addr3=None):
        self.dBm_AntSignal = dBm_AntSignal
        self.addr1, self.addr2, self.addr3 = addr1, addr2, addr3


class TestOui(unittest.TestCase):
    def test_known_vendor(self):
        self.assertEqual(oui.vendor("40:16:3B:11:22:33"), "Hikvision")

    def test_randomized_mac_flagged(self):
        # 0x02 has the locally-administered bit set.
        self.assertEqual(oui.vendor("02:11:22:33:44:55"), "(randomized MAC)")

    def test_unknown_returns_blank(self):
        self.assertEqual(oui.vendor("08:00:27:00:00:01"), "")

    def test_bilian_yoosee_vendor(self):
        self.assertIn("Bilian", oui.vendor("FC:23:CD:6B:8A:FB"))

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
             mock.patch.object(cameras, "rtsp_probe", return_value=(set(), "")):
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
             mock.patch.object(cameras, "rtsp_probe",
                               return_value=({"USER_CMD_SET", "DESCRIBE"}, "")):
            out, note = cameras.hunt(hosts, scope="192.168.0.0/24")
        self.assertIn("IP camera (Yoosee/Gwell family)", out[0].labels)
        self.assertIn("camera (likely)", out[0].labels)

    def test_hunt_rtsp_disabled_skips_fingerprint(self):
        hosts = [Host(ip="192.168.0.20", mac="fc:23:cd:6b:8a:fb")]
        with mock.patch.object(cameras, "scan_ports", return_value=[554]), \
             mock.patch.object(cameras, "ws_discovery", return_value={}), \
             mock.patch.object(cameras, "rtsp_probe") as rtsp:
            out, note = cameras.hunt(hosts, scope="192.168.0.0/24", rtsp=False)
        rtsp.assert_not_called()
        self.assertNotIn("IP camera (Yoosee/Gwell family)", out[0].labels)

    def test_parse_server_and_vendor(self):
        resp = ("RTSP/1.0 200 OK\r\nCSeq: 1\r\n"
                "Server: H264DVR 1.0\r\n\r\n")
        self.assertEqual(cameras.parse_server(resp), "H264DVR 1.0")
        self.assertEqual(cameras.rtsp_server_vendor("H264DVR 1.0"),
                         "Xiongmai (H264DVR)")

    def test_rtsp_server_vendor_brand_token(self):
        self.assertEqual(cameras.rtsp_server_vendor("Hikvision/V5.5"), "Hikvision")
        self.assertEqual(cameras.rtsp_server_vendor("Apache/2.4"), "")

    def test_vendor_by_path_matches_hikvision(self):
        def status(ip, port, path, timeout=2.0):
            return 401 if "Streaming/Channels" in path else 404
        with mock.patch.object(cameras, "rtsp_path_status", side_effect=status):
            self.assertEqual(cameras.rtsp_vendor_by_path("1.2.3.4", 554),
                             "Hikvision")

    def test_vendor_by_path_none(self):
        with mock.patch.object(cameras, "rtsp_path_status", return_value=404):
            self.assertEqual(cameras.rtsp_vendor_by_path("1.2.3.4", 554), "")

    def test_hunt_vendor_from_path(self):
        hosts = [Host(ip="192.168.0.30", mac="aa:bb:cc:dd:ee:ff")]
        with mock.patch.object(cameras, "scan_ports", return_value=[554]), \
             mock.patch.object(cameras, "ws_discovery", return_value={}), \
             mock.patch.object(cameras, "rtsp_probe",
                               return_value=(set(), "Server: foo")), \
             mock.patch.object(cameras, "rtsp_vendor_by_path",
                               return_value="Dahua"):
            out, note = cameras.hunt(hosts, scope="192.168.0.0/24")
        self.assertIn("IP camera (Dahua)", out[0].labels)
        self.assertIn("camera (likely)", out[0].labels)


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

    def test_model_from_props_bytes(self):
        self.assertEqual(
            fingerprint._model_from_props({b"model": b"iPhone15,2"}), "iPhone15,2")

    def test_model_from_props_am_and_str(self):
        self.assertEqual(
            fingerprint._model_from_props({"am": "AppleTV5,3"}), "AppleTV5,3")

    def test_model_from_props_prefers_model(self):
        self.assertEqual(
            fingerprint._model_from_props({b"am": b"x", b"model": b"iPad14,1"}),
            "iPad14,1")

    def test_model_from_props_empty(self):
        self.assertEqual(fingerprint._model_from_props(None), "")
        self.assertEqual(fingerprint._model_from_props({b"foo": b"bar"}), "")

    def test_enrich_passes_iface_to_mdns(self):
        host = Host(ip="192.168.0.5", mac="x", labels=[])
        with mock.patch.object(fingerprint, "ssdp_discover", return_value={}), \
             mock.patch.object(fingerprint, "mdns_discover",
                               return_value=({}, "")) as m:
            fingerprint.enrich([host], timeout=0.0, scope="192.168.0.0/24",
                               iface_ip="192.168.0.9")
        self.assertEqual(m.call_args.kwargs.get("iface_ip"), "192.168.0.9")

    def test_model_from_txt_list(self):
        self.assertEqual(
            fingerprint._model_from_txt([b"foo=bar", b"model=iPhone15,2"]),
            "iPhone15,2")

    def test_model_from_txt_blob_and_am(self):
        # a raw length-prefixed TXT blob (control chars join entries)
        self.assertEqual(
            fingerprint._model_from_txt(b"\x09am=AppleTV5,3"), "AppleTV5,3")

    def test_model_from_txt_empty(self):
        self.assertEqual(fingerprint._model_from_txt(None), "")
        self.assertEqual(fingerprint._model_from_txt([b"ipv=4"]), "")

    def test_dns_roundtrip_parses_model(self):
        try:
            from scapy.all import DNS, DNSRR
        except Exception:
            self.skipTest("scapy not available")
        resp = DNS(qr=1, an=DNSRR(rrname="alex._device-info._tcp.local",
                                  type="TXT", rdata=[b"model=iPhone15,2"]))
        parsed = DNS(bytes(resp))
        rrs = fingerprint._dns_rrs(parsed, DNSRR)
        models = [fingerprint._model_from_txt(getattr(rr, "rdata", None))
                  for rr in rrs]
        self.assertIn("iPhone15,2", models)

    def test_device_info_for_unicast_hit(self):
        with mock.patch.object(fingerprint, "mdns_unicast", return_value=(
                {"names": {"alex-iphone.local"}, "model": "iPhone15,2"}, "")), \
             mock.patch.object(fingerprint, "mdns_discover") as browse:
            info, note = fingerprint.device_info_for("192.168.0.11",
                                                     iface_ip="192.168.0.9")
        self.assertEqual(info["model"], "iPhone15,2")
        self.assertEqual(note, "")
        browse.assert_not_called()   # unicast answered, no multicast fallback

    def test_device_info_for_browse_fallback(self):
        with mock.patch.object(fingerprint, "mdns_unicast",
                               return_value=({}, "")), \
             mock.patch.object(fingerprint, "mdns_discover", return_value=(
                 {"192.168.0.11": {"names": {"x-iphone.local"},
                                   "services": {"_device-info._tcp.local."},
                                   "model": "iPhone15,2"}}, "")):
            info, note = fingerprint.device_info_for("192.168.0.11",
                                                     iface_ip="192.168.0.9")
        self.assertEqual(info["model"], "iPhone15,2")

    def test_device_info_for_absent_host(self):
        with mock.patch.object(fingerprint, "mdns_unicast",
                               return_value=({}, "")), \
             mock.patch.object(fingerprint, "mdns_discover",
                               return_value=({}, "")):
            info, note = fingerprint.device_info_for("192.168.0.11",
                                                     iface_ip="192.168.0.9")
        self.assertEqual(info, {})
        self.assertEqual(note, "")

    def test_device_info_for_no_zeroconf(self):
        with mock.patch.object(fingerprint, "mdns_unicast",
                               return_value=({}, "")), \
             mock.patch.object(fingerprint, "mdns_discover",
                               return_value=({}, "zeroconf not installed")):
            info, note = fingerprint.device_info_for("192.168.0.11",
                                                     iface_ip="192.168.0.9")
        self.assertEqual(info, {})
        self.assertIn("zeroconf", note)

    def test_enrich_sets_model_and_label(self):
        host = Host(ip="192.168.0.5", mac="x", labels=[])
        with mock.patch.object(fingerprint, "ssdp_discover", return_value={}), \
             mock.patch.object(fingerprint, "mdns_discover", return_value=(
                 {"192.168.0.5": {"names": {"Cris-iPhone.local"},
                                  "services": {"_device-info._tcp.local."},
                                  "model": "iPhone15,2"}}, "")):
            hosts, _note = fingerprint.enrich([host], timeout=0.0,
                                              scope="192.168.0.0/24")
        self.assertEqual(host.model, "iPhone15,2")
        self.assertIn("iPhone 14 Pro", host.labels)


class TestIdentify(unittest.TestCase):
    def test_apple_name_known(self):
        self.assertEqual(identify.apple_name("iPhone15,2"), "iPhone 14 Pro")
        self.assertEqual(identify.apple_name("AudioAccessory5,1"), "HomePod mini")

    def test_apple_name_unknown(self):
        self.assertEqual(identify.apple_name("iPhone99,9"), "")
        self.assertEqual(identify.apple_name(""), "")

    def test_model_label_raw_fallback(self):
        # an Apple-shaped id we don't map is shown raw, never guessed
        self.assertEqual(identify.model_label("iPhone99,9"),
                         "Apple device (iPhone99,9)")
        self.assertEqual(identify.model_label("not-an-id"), "")

    def test_device_label_precedence(self):
        self.assertEqual(
            identify.device_label(Host(ip="1", mac="", model="iPhone15,2")),
            "iPhone 14 Pro")
        self.assertEqual(
            identify.device_label(Host(ip="1", mac="",
                                       labels=["Smart TV / media renderer"])),
            "Smart TV / media renderer")
        self.assertEqual(
            identify.device_label(Host(ip="1", mac="", vendor="Hikvision")),
            "Hikvision")
        self.assertEqual(
            identify.device_label(Host(ip="1", mac="", vendor="(randomized MAC)")),
            "randomized MAC")
        self.assertEqual(
            identify.device_label(Host(ip="1", mac="")), "unknown device")

    def test_apply_dedupes(self):
        host = Host(ip="1.1.1.1", mac="x")
        fingerprint._apply(host, "IP camera (Dahua)", "camera?")
        fingerprint._apply(host, "IP camera (Dahua)", "camera?")
        self.assertEqual(host.labels, ["IP camera (Dahua)", "camera?"])


class TestYoosee(unittest.TestCase):
    # the real :10167 announce beacon captured from a camera (first bytes)
    BEACON = bytes.fromhex(
        "010000000000"                          # 6-byte header
        + "3366393337396338636333623432376662")  # ASCII "3f9379c8cc3b427fb"

    def test_build_probe_length_and_magic(self):
        p = yoosee.build_probe(0x42)
        self.assertEqual(len(p), 28)
        self.assertEqual(p[:2], b"\x70\x02")   # magic
        self.assertEqual(p[2:4], b"\x1c\x00")  # length = 28
        self.assertEqual(p[12], 0x42)          # sequence byte

    def test_build_probe_only_seq_varies(self):
        a, b = yoosee.build_probe(1), yoosee.build_probe(2)
        self.assertEqual(a[:12], b[:12])
        self.assertEqual(a[13:], b[13:])
        self.assertNotEqual(a[12], b[12])

    def test_is_own_probe_detects_echo(self):
        self.assertTrue(yoosee._is_own_probe(yoosee.build_probe(200)))
        self.assertFalse(yoosee._is_own_probe(self.BEACON))

    def test_parse_beacon_extracts_device_id(self):
        self.assertEqual(yoosee.parse_beacon(self.BEACON),
                         "3f9379c8cc3b427fb")

    def test_parse_beacon_none(self):
        self.assertEqual(yoosee.parse_beacon(b"\x01\x02\x03nothinghere"), "")

    def test_scope_for(self):
        self.assertEqual(yoosee.scope_for("192.168.0.18"), "192.168.0.0/24")

    def test_discover_merges_sources(self):
        with mock.patch.object(yoosee, "active_probe",
                               return_value={"192.168.0.20": b"x"}), \
             mock.patch.object(yoosee, "passive_listen",
                               return_value={"192.168.0.20": "deadbeef"}):
            out = yoosee.discover("192.168.0.18", seconds=0)
        self.assertEqual(out["192.168.0.20"]["device_id"], "deadbeef")
        self.assertEqual(sorted(out["192.168.0.20"]["via"]),
                         ["10167-beacon", "8899-probe"])


class TestAudit(unittest.TestCase):
    OK = "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n"
    DIGEST_401 = ('RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n'
                  'WWW-Authenticate: Digest realm="IPCamera", nonce="abc123"\r\n\r\n')
    BASIC_401 = ('RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n'
                 'WWW-Authenticate: Basic realm="IPCamera"\r\n\r\n')

    def test_status_parse(self):
        self.assertEqual(audit._status(self.OK), 200)
        self.assertEqual(audit._status(self.DIGEST_401), 401)
        self.assertEqual(audit._status("garbage"), 0)

    def test_parse_www_auth_digest(self):
        chal = audit._parse_www_auth(self.DIGEST_401)
        self.assertEqual(chal["scheme"], "digest")
        self.assertEqual(chal["realm"], "IPCamera")
        self.assertEqual(chal["nonce"], "abc123")

    def test_basic_header_roundtrip(self):
        import base64
        h = audit._basic_header("admin", "123456")
        self.assertTrue(h.startswith("Basic "))
        self.assertEqual(base64.b64decode(h.split()[1]).decode(), "admin:123456")

    def test_digest_header_has_response(self):
        chal = audit._parse_www_auth(self.DIGEST_401)
        h = audit._digest_header("admin", "x", "DESCRIBE",
                                 "rtsp://1.2.3.4:554/", chal)
        self.assertIn('username="admin"', h)
        self.assertRegex(h, r'response="[0-9a-f]{32}"')

    def test_open_no_auth(self):
        with mock.patch.object(audit, "_rtsp_exchange", return_value=self.OK):
            r = audit.audit_path("1.2.3.4", 554, "/onvif1")
        self.assertEqual(r["outcome"], "open-no-auth")

    def test_open_default_cred(self):
        def fake(ip, port, request, timeout=3.0):
            return self.OK if "Authorization:" in request else self.DIGEST_401
        with mock.patch.object(audit, "_rtsp_exchange", side_effect=fake):
            r = audit.audit_path("1.2.3.4", 554, "/onvif1")
        self.assertEqual(r["outcome"], "open-default-cred")
        self.assertTrue(r["detail"].startswith("admin:"))

    def test_auth_required_defaults_rejected(self):
        with mock.patch.object(audit, "_rtsp_exchange", return_value=self.BASIC_401):
            r = audit.audit_path("1.2.3.4", 554, "/onvif1")
        self.assertEqual(r["outcome"], "auth-required")

    def test_no_response(self):
        with mock.patch.object(audit, "_rtsp_exchange", return_value=""):
            r = audit.audit_path("1.2.3.4", 554, "/onvif1")
        self.assertEqual(r["outcome"], "no-response")

    def test_method_rejected_405(self):
        resp = "RTSP/1.0 405 Method Not Allowed\r\nCSeq: 1\r\nAllow: DESCRIBE\r\n\r\n"
        with mock.patch.object(audit, "_rtsp_exchange", return_value=resp):
            r = audit.audit_path("1.2.3.4", 554, "/onvif1")
        self.assertEqual(r["outcome"], "method-rejected")

    def test_verdict_picks_worst(self):
        def fake(ip, port, request, timeout=3.0):
            # /onvif1 open with no auth; everything else demands auth
            return self.OK if "/onvif1 " in request else self.BASIC_401
        with mock.patch.object(audit, "_rtsp_exchange", side_effect=fake):
            results, verdict = audit.audit_camera("1.2.3.4", paths=["/", "/onvif1"])
        self.assertEqual(verdict, "open-no-auth")


class TestGrabber(unittest.TestCase):
    OK = "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n"
    DIGEST_401 = ('RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n'
                  'WWW-Authenticate: Digest realm="IPCamera", nonce="abc123"\r\n\r\n')

    def test_stream_url_set_when_open_no_auth(self):
        with mock.patch.object(audit, "_rtsp_exchange", return_value=self.OK):
            r = audit.audit_path("1.2.3.4", 554, "/onvif1")
        self.assertEqual(r["stream_url"], "rtsp://1.2.3.4:554/onvif1")

    def test_stream_url_includes_default_cred(self):
        def fake(ip, port, request, timeout=3.0):
            return self.OK if "Authorization:" in request else self.DIGEST_401
        with mock.patch.object(audit, "_rtsp_exchange", side_effect=fake):
            r = audit.audit_path("1.2.3.4", 554, "/onvif1")
        self.assertTrue(r["stream_url"].startswith("rtsp://admin:"))
        self.assertIn("@1.2.3.4:554/onvif1", r["stream_url"])

    def _fake_cv2(self, opened=True, read=(True, "FRAME"), wrote=True):
        cap = mock.Mock()
        cap.isOpened.return_value = opened
        cap.read.return_value = read
        cv2 = mock.Mock()
        cv2.VideoCapture.return_value = cap
        cv2.imwrite.return_value = wrote
        return cv2, cap

    def test_grab_frame_success(self):
        cv2, cap = self._fake_cv2()
        with mock.patch.object(audit, "_import_cv2", return_value=cv2), \
             mock.patch("os.makedirs"):
            ok = audit.grab_frame("rtsp://1.2.3.4:554/onvif1", "reports/x.jpg")
        self.assertTrue(ok)
        cv2.imwrite.assert_called_once_with("reports/x.jpg", "FRAME")
        cap.release.assert_called_once()

    def test_grab_frame_no_frame(self):
        cv2, _ = self._fake_cv2(read=(False, None))
        with mock.patch.object(audit, "_import_cv2", return_value=cv2):
            ok = audit.grab_frame("rtsp://1.2.3.4:554/onvif1", "reports/x.jpg")
        self.assertFalse(ok)

    def test_grab_frame_unavailable_without_opencv(self):
        with mock.patch.object(audit, "_import_cv2",
                               side_effect=ImportError("no cv2")):
            with self.assertRaises(audit.GrabUnavailable):
                audit.grab_frame("rtsp://1.2.3.4:554/onvif1", "reports/x.jpg")

    def test_proof_path_is_in_reports(self):
        p = audit.proof_path("1.2.3.4")
        self.assertTrue(p.replace("\\", "/").startswith("reports/1.2.3.4_proof_"))
        self.assertTrue(p.endswith(".jpg"))


class TestRssi(unittest.TestCase):
    def test_ema_first_sample(self):
        self.assertEqual(rssi.ema(None, -50), -50)

    def test_ema_smooths(self):
        self.assertAlmostEqual(rssi.ema(-50, -60, alpha=0.5), -55.0)

    def test_dbm_bar_near_is_full(self):
        bar = rssi.dbm_bar(rssi.NEAR_DBM, width=10)
        self.assertEqual(bar, "[##########]")

    def test_dbm_bar_far_is_empty(self):
        bar = rssi.dbm_bar(rssi.FAR_DBM, width=10)
        self.assertEqual(bar, "[----------]")

    def test_dbm_bar_clamps_out_of_range(self):
        self.assertEqual(rssi.dbm_bar(-10, width=8), "[########]")
        self.assertEqual(rssi.dbm_bar(-120, width=8), "[--------]")

    def test_dbm_quality_levels(self):
        self.assertIn("VERY CLOSE", rssi.dbm_quality(-40))
        self.assertIn("room", rssi.dbm_quality(-55))
        self.assertIn("weak", rssi.dbm_quality(-95))

    def test_frame_signal_reads_dbm(self):
        self.assertEqual(rssi.frame_signal(_FakePkt(dBm_AntSignal=-47)), -47)

    def test_frame_signal_none_when_absent(self):
        self.assertIsNone(rssi.frame_signal(_FakePkt()))

    def test_frame_matches_on_any_address(self):
        pkt = _FakePkt(addr2="FC:23:CD:6B:8A:FB")
        self.assertTrue(rssi.frame_matches(pkt, "fc:23:cd:6b:8a:fb"))
        self.assertFalse(rssi.frame_matches(_FakePkt(addr1="aa:bb:cc:dd:ee:ff"),
                                            "fc:23:cd:6b:8a:fb"))


class TestWebGui(unittest.TestCase):
    def _consent(self):
        return mock.patch.object(webgui.consent, "ensure_authorized",
                                 return_value={})

    def test_discover_builds_table(self):
        host = Host(ip="192.168.0.20", mac="fc:23:cd:6b:8a:fb", vendor="Bilian")
        with mock.patch.object(webgui.net, "local_subnet",
                               return_value="192.168.0.0/24"), \
             self._consent(), \
             mock.patch.object(webgui, "discover", return_value=([host], "arp")), \
             mock.patch.object(webgui.report, "resolve_hostnames",
                               side_effect=lambda h: h):
            r = webgui.run_action("discover")
        self.assertTrue(r["ok"])
        self.assertEqual(r["columns"][0], "IP")
        self.assertEqual(r["rows"][0][0], "192.168.0.20")

    def test_cameras_runs_hunt(self):
        host = Host(ip="192.168.0.20", mac="x")
        with mock.patch.object(webgui.net, "local_subnet",
                               return_value="192.168.0.0/24"), \
             self._consent(), \
             mock.patch.object(webgui, "discover", return_value=([host], "arp")), \
             mock.patch.object(webgui.fingerprint, "enrich",
                               return_value=([host], "fp")), \
             mock.patch.object(webgui.cameras, "hunt",
                               return_value=([host], "cam-note")), \
             mock.patch.object(webgui.report, "resolve_hostnames",
                               side_effect=lambda h: h):
            r = webgui.run_action("cameras")
        self.assertTrue(r["ok"])
        self.assertIn("cam-note", r["note"])

    def test_audit_lists_verdict(self):
        res = [{"path": "/onvif1", "outcome": "method-rejected",
                "detail": "RTSP 405"}]
        with self._consent(), \
             mock.patch.object(webgui.audit_mod, "audit_camera",
                               return_value=(res, "method-rejected")):
            r = webgui.run_action("audit", {"target": "192.168.0.20"})
        self.assertTrue(r["ok"])
        self.assertTrue(any("VERDICT" in l for l in r["lines"]))

    def test_audit_needs_target(self):
        self.assertFalse(webgui.run_action("audit", {})["ok"])

    def test_rssi_monitor_unavailable(self):
        with mock.patch.object(webgui.net, "local_subnet",
                               return_value="192.168.0.0/24"), \
             self._consent(), \
             mock.patch.object(webgui.rssi, "monitor",
                               side_effect=webgui.rssi.MonitorUnavailable("no mon")):
            r = webgui.run_action("rssi", {"target_mac": "aa:bb:cc:dd:ee:ff"})
        self.assertFalse(r["ok"])
        self.assertIn("no mon", r["lines"][0])

    def test_unknown_action(self):
        self.assertFalse(webgui.run_action("bogus")["ok"])

    def test_discover_without_subnet(self):
        with mock.patch.object(webgui.net, "local_subnet", return_value=None):
            r = webgui.run_action("discover")
        self.assertFalse(r["ok"])

    def test_view_opens_stream(self):
        res = [{"path": "/onvif1", "outcome": "open-no-auth", "detail": "",
                "stream_url": "rtsp://cam/onvif1"}]
        with self._consent(), \
             mock.patch.object(webgui.audit_mod, "audit_camera",
                               return_value=(res, "open-no-auth")):
            r = webgui.run_action("view", {"target": "192.168.0.20",
                                           "password": "secret"})
        self.assertTrue(r["ok"])
        self.assertIn("stream_id", r)
        self.assertEqual(webgui._VIEW_STREAMS[r["stream_id"]], "rtsp://cam/onvif1")

    def test_view_no_reachable_stream(self):
        res = [{"path": "/onvif1", "outcome": "method-rejected",
                "detail": "RTSP 405"}]
        with self._consent(), \
             mock.patch.object(webgui.audit_mod, "audit_camera",
                               return_value=(res, "method-rejected")):
            r = webgui.run_action("view", {"target": "192.168.0.20",
                                           "password": "x"})
        self.assertFalse(r["ok"])

    def test_view_needs_target(self):
        self.assertFalse(webgui.run_action("view", {})["ok"])

    def test_snapshot_returns_jpeg_bytes(self):
        cap = mock.Mock()
        cap.isOpened.return_value = True
        cap.read.return_value = (True, "FRAME")
        cv2 = mock.Mock()
        cv2.VideoCapture.return_value = cap
        cv2.imencode.return_value = (True, b"\xff\xd8jpg")
        with mock.patch.object(audit, "_import_cv2", return_value=cv2):
            data = audit.snapshot("rtsp://cam/onvif1")
        self.assertEqual(data, b"\xff\xd8jpg")
        cap.release.assert_called_once()

    def test_snapshot_none_when_closed(self):
        cap = mock.Mock()
        cap.isOpened.return_value = False
        cv2 = mock.Mock()
        cv2.VideoCapture.return_value = cap
        with mock.patch.object(audit, "_import_cv2", return_value=cv2):
            self.assertIsNone(audit.snapshot("rtsp://cam/onvif1"))

    def test_run_action_map_roles(self):
        gw = Host(ip="192.168.0.1", mac="00:fc:8d:aa:bb:cc", labels=[])
        cam = Host(ip="192.168.0.20", mac="x", open_ports=[554],
                   labels=["camera (likely)"])
        pc = Host(ip="192.168.0.5", mac="y", labels=[])
        with mock.patch.object(webgui.net, "local_subnet",
                               return_value="192.168.0.0/24"), \
             self._consent(), \
             mock.patch.object(webgui, "discover",
                               return_value=([gw, cam, pc], "arp")), \
             mock.patch.object(webgui.fingerprint, "enrich",
                               return_value=([gw, cam, pc], "fp")), \
             mock.patch.object(webgui.cameras, "hunt",
                               return_value=([gw, cam, pc], "cam")), \
             mock.patch.object(webgui.report, "resolve_hostnames",
                               side_effect=lambda h: h):
            r = webgui.run_action("map")
        self.assertTrue(r["ok"])
        roles = {n["ip"]: n["role"] for n in r["nodes"]}
        self.assertEqual(roles["192.168.0.1"], "gateway")
        self.assertEqual(roles["192.168.0.20"], "camera")
        self.assertEqual(roles["192.168.0.5"], "host")
        # every node carries an identity label for the map
        self.assertTrue(all("label" in n for n in r["nodes"]))

    def test_merge_yoosee_adds_and_labels(self):
        existing = Host(ip="192.168.0.20", mac="x", labels=[])
        hosts = [existing]
        found = {"192.168.0.20": {"via": ["beacon"], "device_id": "a"},
                 "192.168.0.99": {"via": ["probe"], "device_id": "b"},
                 "10.0.0.5": {"via": ["probe"], "device_id": "c"}}
        webgui._merge_yoosee(hosts, found, "192.168.0.0/24")
        ips = {h.ip for h in hosts}
        self.assertIn("192.168.0.99", ips)      # new in-scope host added
        self.assertNotIn("10.0.0.5", ips)       # out of scope skipped
        self.assertIn("IP camera (Yoosee/Gwell family)", existing.labels)

    def test_cameras_folds_in_yoosee(self):
        host = Host(ip="192.168.0.5", mac="x", labels=[])
        with mock.patch.object(webgui.net, "local_subnet",
                               return_value="192.168.0.0/24"), \
             self._consent(), \
             mock.patch.object(webgui, "discover", return_value=([host], "arp")), \
             mock.patch.object(webgui.fingerprint, "enrich",
                               return_value=([host], "fp")), \
             mock.patch.object(webgui.cameras, "hunt",
                               return_value=([host], "cam")), \
             mock.patch.object(webgui.net, "primary_ipv4",
                               return_value="192.168.0.5"), \
             mock.patch.object(webgui.yoosee, "discover",
                               return_value={"192.168.0.20": {"via": ["beacon"],
                                                              "device_id": "a"}}), \
             mock.patch.object(webgui.report, "resolve_hostnames",
                               side_effect=lambda h: h):
            r = webgui.run_action("cameras")
        self.assertTrue(r["ok"])
        self.assertIn("192.168.0.20", [row[0] for row in r["rows"]])

    def test_terminal_echo(self):
        webgui._TERM_STATE["cwd"] = os.getcwd()
        out = []
        webgui._run_terminal("echo wifirecon_term_test",
                             lambda ev, d: out.append((ev, d)) or True)
        joined = " ".join(d for ev, d in out if ev == "out")
        self.assertIn("wifirecon_term_test", joined)
        self.assertEqual(out[-1], ("end", "0"))

    def test_terminal_cd_persists(self):
        saved = webgui._TERM_STATE.get("cwd")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                webgui._TERM_STATE["cwd"] = os.getcwd()
                webgui._run_terminal("cd " + tmp, lambda ev, d: True)
                self.assertEqual(os.path.realpath(webgui._TERM_STATE["cwd"]),
                                 os.path.realpath(tmp))
        finally:
            webgui._TERM_STATE["cwd"] = saved or os.getcwd()

    def test_run_action_progress_steps(self):
        host = Host(ip="192.168.0.5", mac="x")
        steps = []
        with mock.patch.object(webgui.net, "local_subnet",
                               return_value="192.168.0.0/24"), \
             self._consent(), \
             mock.patch.object(webgui, "discover", return_value=([host], "arp")), \
             mock.patch.object(webgui.report, "resolve_hostnames",
                               side_effect=lambda h: h):
            r = webgui.run_action("discover", progress=steps.append)
        self.assertTrue(r["ok"])
        self.assertTrue(any("ARP sweep" in s for s in steps))

    def test_load_html_injects_token(self):
        html = webgui._load_html("TOK123")
        self.assertIn("TOK123", html)
        self.assertNotIn("__TOKEN__", html)


class TestEgress(unittest.TestCase):
    def test_is_public(self):
        self.assertTrue(egress.is_public("8.8.8.8"))
        self.assertFalse(egress.is_public("192.168.0.20"))
        self.assertFalse(egress.is_public("10.1.2.3"))
        self.assertFalse(egress.is_public("not-an-ip"))

    def test_classify_tls_by_payload(self):
        # TLS record: handshake (0x16) + version 0x03xx
        self.assertEqual(egress.classify("TCP", 8443, b"\x16\x03\x01\x00\x50"),
                         "encrypted (TLS)")

    def test_classify_plaintext_http(self):
        self.assertEqual(egress.classify("TCP", 80, b"GET / HTTP/1.1\r\n"),
                         "plaintext (HTTP)")

    def test_classify_udp_opaque(self):
        self.assertEqual(egress.classify("UDP", 10167), "UDP (proprietary/opaque)")

    def test_classify_port_hint(self):
        self.assertEqual(egress.classify("TCP", 443), "encrypted (TLS port)")
        self.assertEqual(egress.classify("TCP", 8081), "unknown")

    def test_summarize_sorts_public_first(self):
        flows = {
            ("192.168.0.1", 53, "UDP"): {"out": 1, "in": 1, "bytes": 100, "class": ""},
            ("47.52.1.1", 8800, "UDP"): {"out": 5, "in": 5, "bytes": 5000,
                                         "class": "UDP (proprietary/opaque)"},
        }
        rows = egress.summarize(flows)
        self.assertTrue(rows[0]["public"])
        self.assertEqual(rows[0]["remote"], "47.52.1.1")

    def test_geolocate_parses_batch(self):
        fake = [{"query": "47.52.1.1", "country": "China", "countryCode": "CN",
                 "org": "Alibaba", "as": "AS37963"}]
        resp = mock.MagicMock()
        resp.read.return_value = json.dumps(fake).encode()
        resp.__enter__.return_value = resp
        with mock.patch.object(egress.urllib.request, "urlopen", return_value=resp):
            out = egress.geolocate(["47.52.1.1", "192.168.0.1"])
        self.assertEqual(out["47.52.1.1"]["cc"], "CN")
        self.assertNotIn("192.168.0.1", out)  # private IPs are not sent

    def test_geolocate_empty_without_public(self):
        self.assertEqual(egress.geolocate(["192.168.0.1", "10.0.0.2"]), {})

    def test_run_action_egress(self):
        rows = [{"remote": "47.52.1.1", "port": 8800, "proto": "UDP",
                 "public": True, "class": "UDP (proprietary/opaque)", "pkts": 10,
                 "bytes": 9000}]
        with mock.patch.object(webgui.net, "local_subnet",
                               return_value="192.168.0.0/24"), \
             mock.patch.object(webgui.consent, "ensure_authorized",
                               return_value={}), \
             mock.patch.object(webgui.egress_mod, "observe", return_value=rows):
            r = webgui.run_action("egress", {"target": "192.168.0.20"})
        self.assertTrue(r["ok"])
        self.assertIn("leaving the LAN", r["note"])
        self.assertEqual(r["rows"][0][0], "PUBLIC")

    def test_run_action_egress_unavailable(self):
        with mock.patch.object(webgui.consent, "ensure_authorized",
                               return_value={}), \
             mock.patch.object(webgui.egress_mod, "observe",
                               side_effect=egress.EgressUnavailable("no npcap")):
            r = webgui.run_action("egress", {"target": "192.168.0.20"})
        self.assertFalse(r["ok"])
        self.assertIn("no npcap", r["lines"][0])


class TestWatch(unittest.TestCase):
    def test_state_of_marks_cameras(self):
        hosts = [Host(ip="192.168.0.20", mac="fc:23:cd:aa:bb:cc",
                      open_ports=[554], labels=["camera (likely)"]),
                 Host(ip="192.168.0.5", mac="aa:bb:cc:dd:ee:ff",
                      open_ports=[80], labels=[])]
        state = watch.state_of(hosts)
        self.assertTrue(state["192.168.0.20"]["camera"])
        self.assertFalse(state["192.168.0.5"]["camera"])

    def test_diff_new_and_gone(self):
        old = {"192.168.0.5": {"mac": "x", "ports": [80], "labels": [],
                               "camera": False}}
        new = {"192.168.0.6": {"mac": "y", "ports": [554], "labels": [],
                               "camera": False}}
        d = watch.diff(old, new)
        self.assertEqual(d["new_hosts"], ["192.168.0.6"])
        self.assertEqual(d["gone_hosts"], ["192.168.0.5"])

    def test_diff_new_port_and_camera(self):
        old = {"192.168.0.20": {"mac": "x", "ports": [80], "labels": [],
                                "camera": False}}
        new = {"192.168.0.20": {"mac": "x", "ports": [80, 554],
                                "labels": ["camera (likely)"], "camera": True}}
        d = watch.diff(old, new)
        self.assertEqual(d["changed"][0]["new_ports"], [554])
        self.assertEqual(d["new_cameras"], ["192.168.0.20"])

    def test_diff_no_change(self):
        same = {"192.168.0.5": {"mac": "x", "ports": [80], "labels": [],
                                "camera": False}}
        self.assertFalse(watch.has_changes(watch.diff(same, dict(same))))

    def test_run_once_first_then_change(self):
        hosts_a = [Host(ip="192.168.0.5", mac="x", open_ports=[80], labels=[])]
        hosts_b = hosts_a + [Host(ip="192.168.0.20", mac="y", open_ports=[554],
                                  labels=["camera (likely)"])]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            _d1, _, first1 = watch.run_once("192.168.0.0/24", path,
                                            scan=lambda s: hosts_a)
            self.assertTrue(first1)  # first round just establishes the baseline
            d2, st2, first2 = watch.run_once("192.168.0.0/24", path,
                                             scan=lambda s: hosts_b)
            self.assertFalse(first2)
            self.assertEqual(d2["new_cameras"], ["192.168.0.20"])
            self.assertTrue(os.path.exists(path))

    def test_watch_loop_count(self):
        emitted = []
        hosts = [Host(ip="192.168.0.5", mac="x", open_ports=[80], labels=[])]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            watch.watch("192.168.0.0/24", interval=0, count=2, state_path=path,
                        scan=lambda s: hosts, emit=emitted.append,
                        sleep=lambda s: None)
        self.assertEqual(len(emitted), 2)
        self.assertIn("baseline set", emitted[0])


class TestAssessment(unittest.TestCase):
    def _yoosee_cam(self):
        return Host(ip="192.168.0.20", mac="fc:23:cd:aa:bb:cc", open_ports=[554],
                    labels=["camera (likely)",
                            "IP camera (Yoosee/Gwell family)"])

    def test_rtsp_and_cloud_findings(self):
        findings, summary = assessment.assess([self._yoosee_cam()])
        titles = [f["title"] for f in findings]
        self.assertIn("RTSP reachable on the LAN", titles)
        self.assertIn("Proprietary cloud (P2P) camera", titles)
        self.assertEqual(summary["cameras"], 1)

    def test_egress_public_raises_cloud_to_high(self):
        cam = self._yoosee_cam()
        findings, _ = assessment.assess([cam],
                                        egress_results={cam.ip: True})
        cloud = next(f for f in findings
                     if f["title"] == "Proprietary cloud (P2P) camera")
        self.assertEqual(cloud["severity"], "high")

    def test_open_no_auth_is_critical(self):
        cam = self._yoosee_cam()
        findings, _ = assessment.assess([cam],
                                        audit_results={cam.ip: "open-no-auth"})
        self.assertEqual(findings[0]["severity"], "critical")

    def test_brand_and_web_findings(self):
        cam = Host(ip="192.168.0.30", mac="x", open_ports=[554, 80],
                   labels=["camera (likely)", "IP camera (Dahua)"])
        findings, _ = assessment.assess([cam])
        titles = [f["title"] for f in findings]
        self.assertIn("Dahua camera/DVR identified", titles)
        self.assertIn("Web management interface exposed", titles)

    def test_randomized_mac_info(self):
        h = Host(ip="192.168.0.9", mac="aa:bb:cc:dd:ee:ff",
                 vendor="randomized MAC (locally administered)", labels=[])
        findings, _ = assessment.assess([h])
        self.assertEqual(findings[0]["severity"], "info")

    def test_markdown_renders(self):
        findings, summary = assessment.assess([self._yoosee_cam()])
        md = assessment.to_markdown("192.168.0.0/24", [self._yoosee_cam()],
                                    findings, summary)
        self.assertIn("# Network security assessment", md)
        self.assertIn("MEDIUM", md)

    def test_html_escapes(self):
        h = Host(ip="1.2.3.4<script>", mac="x", open_ports=[554],
                 labels=["camera (likely)"])
        findings, summary = assessment.assess([h])
        page = assessment.to_html("s", [h], findings, summary)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)


class TestHarden(unittest.TestCase):
    def _findings(self):
        return [
            {"severity": "medium", "ip": "192.168.0.20", "title": "RTSP",
             "detail": "", "recommendation": "Require a strong password."},
            {"severity": "critical", "ip": "192.168.0.20", "title": "No auth",
             "detail": "", "recommendation": "Set a strong password now."},
            {"severity": "low", "ip": "192.168.0.30", "title": "RTSP2",
             "detail": "", "recommendation": "Require a strong password."},
        ]

    def test_action_plan_dedups_and_orders(self):
        items = harden.action_plan(self._findings())
        actions = [i["action"] for i in items]
        # the duplicated recommendation appears once
        self.assertEqual(actions.count("Require a strong password."), 1)
        # critical comes first
        self.assertEqual(items[0]["severity"], "critical")
        # no private bookkeeping key leaks out
        self.assertNotIn("_rank", items[0])

    def test_markdown_has_baseline(self):
        items = harden.action_plan(self._findings())
        md = harden.to_markdown("192.168.0.0/24", items,
                                {"cameras": 1, "findings": 3})
        self.assertIn("# Hardening plan", md)
        self.assertIn("Baseline", md)
        self.assertIn("guest SSID", md)

    def test_markdown_no_findings(self):
        md = harden.to_markdown("s", [], {"cameras": 0, "findings": 0})
        self.assertIn("baseline below anyway", md)


class TestCli(unittest.TestCase):
    EXPECTED = {"discover", "fingerprint", "cameras", "yoosee", "audit", "rssi",
                "egress", "watch", "assess", "harden", "gui", "identify"}

    def test_identify_parses_target(self):
        args = cli.build_parser().parse_args(["identify", "-t", "10.0.0.5"])
        self.assertEqual(args.func, cli._cmd_identify)
        self.assertEqual(args.target, "10.0.0.5")

    def _subcommands(self):
        parser = cli.build_parser()
        subs = [a for a in parser._actions
                if isinstance(a, argparse._SubParsersAction)]
        self.assertTrue(subs, "no subparsers found")
        return set(subs[0].choices)

    def test_all_subcommands_wired(self):
        self.assertTrue(self.EXPECTED.issubset(self._subcommands()),
                        f"missing: {self.EXPECTED - self._subcommands()}")

    def test_each_subcommand_has_func(self):
        parser = cli.build_parser()
        subs = [a for a in parser._actions
                if isinstance(a, argparse._SubParsersAction)][0]
        for name, sub in subs.choices.items():
            self.assertIsNotNone(sub.get_default("func"),
                                 f"{name} has no func default")

    def test_main_entry_point_exists(self):
        self.assertTrue(callable(cli.main))


if __name__ == "__main__":
    unittest.main()
