"""Send a package of the post-quantum OTA demo (tools/ota_sign) to the board over USB serial and print the
board's lines. After an accepted update the board reboots; the script reopens the port and waits for READY.
Exit code 0 if the board's RESULT matches --expect (accepted / denied[:reason]), 1 otherwise.
Usage: python3 -I tools/ota_send.py <port> <package> [--expect accepted|denied[:reason]]"""
import os, sys, termios, time, select


def open_port(port, wait_s=20.0):
    t0 = time.time()
    while True:
        try:
            fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            break
        except OSError:
            if time.time() - t0 > wait_s:
                raise
            time.sleep(0.2)
    a = termios.tcgetattr(fd)
    a[0] = 0; a[1] = 0; a[3] = 0
    a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    a[4] = a[5] = termios.B115200
    termios.tcsetattr(fd, termios.TCSANOW, a)
    return fd


class Lines:
    def __init__(self, fd):
        self.fd, self.buf = fd, b""

    def next(self, timeout):
        end = time.time() + timeout
        while b"\n" not in self.buf:
            left = end - time.time()
            if left <= 0:
                return None
            r, _, _ = select.select([self.fd], [], [], left)
            if r:
                try:
                    chunk = os.read(self.fd, 4096)
                except OSError:
                    return None
                self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        line = line.decode("utf-8", "replace").rstrip("\r")
        print("board:", line, flush=True)
        return line


def write_all(fd, data):
    view = memoryview(data)
    while view:
        _, w, _ = select.select([], [fd], [], 5)
        if not w:
            raise TimeoutError("port not writable")
        n = os.write(fd, view)
        view = view[n:]


def wait_for(lines, prefix, timeout):
    end = time.time() + timeout
    while time.time() < end:
        line = lines.next(end - time.time())
        if line is None:
            return None
        if line.startswith(prefix):
            return line
    return None


def main():
    port, pkg_path = sys.argv[1], sys.argv[2]
    expect = sys.argv[sys.argv.index("--expect") + 1] if "--expect" in sys.argv else None
    pkg = open(pkg_path, "rb").read()
    fd = open_port(port)
    lines = Lines(fd)
    time.sleep(0.5)
    write_all(fd, b"STATUS\n")
    if not wait_for(lines, "READY", 10):
        print("no READY from the board"); return 1
    write_all(fd, b"OTA %d\n" % len(pkg))
    if not wait_for(lines, "GO", 5):
        print("no GO from the board"); return 1
    result = None
    off = 0
    while off < len(pkg) and result is None:
        n = min(4096 - off % 4096, len(pkg) - off)
        write_all(fd, pkg[off:off + n])
        off += n
        while True:  # an ACK for this chunk, or an early RESULT
            line = lines.next(30)
            if line is None:
                print("timeout waiting for ACK"); return 1
            if line.startswith("RESULT"):
                result = line; break
            if line.startswith("ACK"):
                break
    if result is None:
        result = wait_for(lines, "RESULT", 60)
    if result is None:
        print("no RESULT"); return 1
    if "ota=accepted" in result:
        wait_for(lines, "REBOOT", 5)
        os.close(fd)
        time.sleep(2.0)
        fd = open_port(port)
        lines = Lines(fd)
        time.sleep(1.0)
        write_all(fd, b"STATUS\n")
        if not wait_for(lines, "READY", 15):
            print("board did not come back with READY"); return 1
    else:
        wait_for(lines, "READY", 5)
    os.close(fd)
    if expect is None:
        return 0
    want_state, _, want_reason = expect.partition(":")
    ok = ("ota=" + want_state) in result and (not want_reason or ("reason=" + want_reason) in result)
    print("EXPECT %s -> %s" % (expect, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
