"""Phase 5 — RTSP access & default-credential audit (owned cameras only).

The point of the whole toolkit: once a camera is found, confirm whether its video
is reachable with **no credentials** or **factory defaults** — the weakness that
lets a stranger (or a breached cloud account) watch the house. This module asks a
camera, over RTSP, whether it would hand over a stream:

* a DESCRIBE with no credentials — if the camera answers 200, the feed is open to
  anyone on the network;
* if it answers 401, a DESCRIBE with each factory credential in turn (Basic and
  Digest are both handled), to see whether a default password still works.

It reports the verdict per RTSP path. The access check itself never SETUP/PLAYs
or pulls video — it establishes *access*, not a recording. An **opt-in** proof
grab (`grab_frame`, CLI `--grab`) can save a single still from a path that was
found open, as undeniable evidence of the exposure; it is off by default, runs
only on your own cameras behind the authorization gate, and writes to the
git-ignored `reports/` directory. Like the rest of the toolkit it is for networks
and cameras you own or are authorized to assess.
"""

import base64
import hashlib
import os
import re
import socket
import time

# RTSP paths cheap cameras commonly expose; Yoosee/Gwell favours /onvif1.
DEFAULT_PATHS = ("/", "/onvif1", "/onvif1/track1", "/live/ch0", "/11", "/12",
                 "/0", "/media/video1",
                 # documented vendor stream paths (Phase 5 / VIEW on known brands)
                 "/Streaming/Channels/101",            # Hikvision
                 "/cam/realmonitor?channel=1&subtype=0",  # Dahua
                 "/h264Preview_01_main",               # Reolink
                 "/media/video1/video")                # Uniview

# factory credentials to try when a path demands auth. Empty password included
# because many of these ship with admin / no password.
DEFAULT_CREDS = (("admin", ""), ("admin", "admin"), ("admin", "123456"),
                 ("admin", "12345"), ("admin", "888888"), ("admin", "6666"),
                 ("root", ""), ("root", "root"))


def _md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def _status(resp):
    """Parse the numeric status from an RTSP response, or 0 if unparseable."""
    m = re.match(r"RTSP/\d\.\d\s+(\d{3})", resp)
    return int(m.group(1)) if m else 0


def _parse_www_auth(resp):
    """Return the WWW-Authenticate challenge as a dict (incl. 'scheme'), or None."""
    m = re.search(r"^WWW-Authenticate:\s*(\w+)\s+(.*)$", resp, re.I | re.M)
    if not m:
        return None
    chal = dict(re.findall(r'(\w+)\s*=\s*"?([^",\r\n]+)"?', m.group(2)))
    chal["scheme"] = m.group(1).lower()
    return chal


def _basic_header(user, password):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Basic {token}"


def _digest_header(user, password, method, uri, chal):
    realm, nonce = chal.get("realm", ""), chal.get("nonce", "")
    qop = chal.get("qop")
    ha1 = _md5(f"{user}:{realm}:{password}")
    ha2 = _md5(f"{method}:{uri}")
    if qop:
        nc, cnonce = "00000001", "0a4f113b"
        resp = _md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
        return (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
                f'uri="{uri}", qop={qop}, nc={nc}, cnonce="{cnonce}", '
                f'response="{resp}"')
    resp = _md5(f"{ha1}:{nonce}:{ha2}")
    return (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", response="{resp}"')


def _auth_header(user, password, method, uri, chal):
    return (_basic_header(user, password) if chal.get("scheme") == "basic"
            else _digest_header(user, password, method, uri, chal))


def _rtsp_exchange(ip, port, request, timeout=3.0):
    """Send one raw RTSP request, return the response text ('' on failure).

    Isolated so the audit logic can be unit-tested without a socket."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(request.encode())
            return s.recv(4096).decode("latin-1", "replace")
    except OSError:
        return ""


def _describe(ip, port, uri, cseq, timeout, auth=None):
    headers = [f"DESCRIBE {uri} RTSP/1.0", f"CSeq: {cseq}",
               "User-Agent: wifirecon", "Accept: application/sdp"]
    if auth:
        headers.append(f"Authorization: {auth}")
    return _rtsp_exchange(ip, port, "\r\n".join(headers) + "\r\n\r\n", timeout)


def audit_path(ip, port, path, *, creds=DEFAULT_CREDS, timeout=3.0):
    """Audit one RTSP path. Returns a dict describing the access outcome."""
    uri = f"rtsp://{ip}:{port}{path}"
    resp = _describe(ip, port, uri, 1, timeout)
    code = _status(resp)

    if resp == "":
        return {"path": path, "outcome": "no-response", "detail": ""}
    if code == 200:
        return {"path": path, "outcome": "open-no-auth", "detail": "no credentials",
                "stream_url": uri}
    if code in (401, 403):
        chal = _parse_www_auth(resp)
        if not chal:
            return {"path": path, "outcome": "auth-required", "detail": "no challenge"}
        for user, pw in creds:
            auth = _auth_header(user, pw, "DESCRIBE", uri, chal)
            r2 = _describe(ip, port, uri, 2, timeout, auth=auth)
            if _status(r2) == 200:
                shown = pw if pw else "<blank>"
                cred_uri = f"rtsp://{user}:{pw}@{ip}:{port}{path}"
                return {"path": path, "outcome": "open-default-cred",
                        "detail": f"{user}:{shown}", "stream_url": cred_uri}
        return {"path": path, "outcome": "auth-required",
                "detail": f"{chal.get('scheme', '?')} (defaults rejected)"}
    if code == 404:
        return {"path": path, "outcome": "not-found", "detail": ""}
    if code == 405:
        # Yoosee/Gwell firmwares answer 405 to standard RTSP methods (even OPTIONS)
        # while still advertising them in Allow: the real stream rides their
        # proprietary/cloud path, not anonymous RTSP. Not openly accessible here.
        return {"path": path, "outcome": "method-rejected",
                "detail": "RTSP 405 (methods advertised but rejected)"}
    return {"path": path, "outcome": "other", "detail": f"RTSP {code}"}


# worst (most exposed) outcome first — drives the overall verdict
_SEVERITY = ["open-no-auth", "open-default-cred", "auth-required",
             "method-rejected", "not-found", "other", "no-response"]


def audit_camera(ip, port=554, *, paths=DEFAULT_PATHS, creds=DEFAULT_CREDS,
                 timeout=3.0):
    """Audit a camera across RTSP paths. Returns (results, verdict).

    `verdict` is the most-exposed outcome seen: open-no-auth > open-default-cred
    > auth-required > ... so a single reachable path drives the headline."""
    results = [audit_path(ip, port, p, creds=creds, timeout=timeout)
               for p in paths]
    outcomes = {r["outcome"] for r in results}
    verdict = next((o for o in _SEVERITY if o in outcomes), "no-response")
    return results, verdict


class GrabUnavailable(RuntimeError):
    """Raised when a proof frame cannot be grabbed (OpenCV missing)."""


def _import_cv2():
    """Import OpenCV lazily (heavy, optional). Isolated so tests can patch it."""
    import cv2
    return cv2


def grab_frame(rtsp_url, out_path, *, timeout=5.0):
    """Save one still from an open RTSP stream as proof; return True on success.

    Opt-in evidence for a feed the audit already found open — not used by the
    access check. Reads a single frame via OpenCV and writes it to `out_path`;
    never records video. Raises GrabUnavailable if OpenCV is not installed."""
    try:
        cv2 = _import_cv2()
    except Exception as exc:  # ImportError, or a broken OpenCV build
        raise GrabUnavailable("OpenCV is required to grab a proof frame "
                              f"(pip install opencv-python). Detail: {exc}")

    # FFmpeg-backed capture: force TCP and a timeout so a dead stream can't hang.
    os.environ.setdefault("OPENCV_FFMPEG_CAPTURE_OPTIONS",
                          f"rtsp_transport;tcp|stimeout;{int(timeout * 1_000_000)}")
    cap = cv2.VideoCapture(rtsp_url)
    try:
        if not cap.isOpened():
            return False
        ok, frame = cap.read()
        if not ok or frame is None:
            return False
        parent = os.path.dirname(out_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        return bool(cv2.imwrite(out_path, frame))
    finally:
        cap.release()


def snapshot(rtsp_url, *, timeout=5.0):
    """Grab one frame from an open RTSP stream and return it as JPEG bytes.

    In-memory sibling of grab_frame for the live GUI view: no file is written and
    no video is recorded. Returns None if the stream will not open or yields no
    frame. Raises GrabUnavailable if OpenCV is not installed."""
    try:
        cv2 = _import_cv2()
    except Exception as exc:
        raise GrabUnavailable("OpenCV is required to view a stream "
                              f"(pip install opencv-python). Detail: {exc}")

    os.environ.setdefault("OPENCV_FFMPEG_CAPTURE_OPTIONS",
                          f"rtsp_transport;tcp|stimeout;{int(timeout * 1_000_000)}")
    cap = cv2.VideoCapture(rtsp_url)
    try:
        if not cap.isOpened():
            return None
        ok, frame = cap.read()
        if not ok or frame is None:
            return None
        ok2, buf = cv2.imencode(".jpg", frame)
        return bytes(buf) if ok2 else None
    finally:
        cap.release()


def proof_path(ip, directory="reports"):
    """A git-ignored output path for a proof frame of `ip`."""
    return os.path.join(directory, f"{ip}_proof_{int(time.time())}.jpg")
