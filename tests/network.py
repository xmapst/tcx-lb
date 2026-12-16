"""Run through make test-network, inside a disposable network namespace."""
import os
import pathlib
import subprocess
import sys
import tempfile
import time

# Ensure even direct invocation changes only a disposable network namespace.
if len(sys.argv) == 2:
    os.execvp("unshare", ["unshare", "--net", sys.executable, __file__, sys.argv[1], "--isolated"])
if len(sys.argv) != 3 or sys.argv[2] != "--isolated":
    raise SystemExit("usage: network.py /path/to/xvs")
binary = str(pathlib.Path(sys.argv[1]).resolve())
processes = []
hosts = {}


def cmd(*args):
    return subprocess.check_output(args, text=True)


def inside(node, *args):
    return ["nsenter", "-t", str(hosts[node].pid), "-n", *args]


def start(args, **opts):
    child = subprocess.Popen(args, **opts)
    processes.append(child)
    return child


def spawn(node):
    child = start(["unshare", "--net", "sleep", "120"])
    hosts[node] = child
    for _ in range(100):
        if os.readlink(f"/proc/{child.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
            break
        time.sleep(.01)
    else:
        raise RuntimeError("could not create network namespace")
    cmd(*inside(node, "ip", "link", "set", "lo", "up"))


def link(node, iface, local, remote, local6, remote6):
    cmd("ip", "link", "add", iface, "type", "veth", "peer", "name", node)
    cmd("ip", "link", "set", node, "netns", str(hosts[node].pid))
    cmd("ip", "link", "set", iface, "up")
    cmd("ip", "address", "add", local + "/24", "dev", iface)
    cmd("ip", "-6", "address", "add", local6 + "/64", "dev", iface, "nodad")
    cmd(*inside(node, "ip", "link", "set", node, "up"))
    cmd(*inside(node, "ip", "address", "add", remote + "/24", "dev", node))
    cmd(*inside(node, "ip", "-6", "address", "add", remote6 + "/64", "dev", node, "nodad"))


config = """
conntrack:
  tcp_capacity: 256
  udp_capacity: 256
interfaces:
  - iface: front
    listeners:
      - ip: 198.51.100.100
        protocol: udp
        port: 9001
        backends:
          - addr: "192.0.2.10:8081"
      - ip: 2001:db8:1::100
        protocol: udp
        port: 9001
        backends:
          - addr: "[2001:db8:2::10]:8081"
"""

server = """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.0.2.10", 8081))
print("listening", flush=True)
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(str(len(data)).encode(), addr)
"""

packets = """
import socket, struct
for af,vip in [(socket.AF_INET,'198.51.100.100'),(socket.AF_INET6,'2001:db8:1::100')]:
    v4=af==socket.AF_INET
    raw=socket.socket(af,socket.SOCK_RAW,socket.IPPROTO_ICMP if v4 else socket.IPPROTO_ICMPV6)
    raw.settimeout(2)
    s=socket.socket(af,socket.SOCK_DGRAM)
    s.settimeout(2)
    s.connect((vip,9001))
    if v4:
        s.setsockopt(socket.IPPROTO_IP,10,0) # IP_MTU_DISCOVER, IP_PMTUDISC_DONT
        s.send(b'x'*1400)
        assert s.recv(100)==b'1400'
        s.send(b'x'*3000)
        assert s.recv(100)==b'3000'
        s.setsockopt(socket.IPPROTO_IP,10,3) # force DF and ignore cached PMTU
    else:
        s.setsockopt(socket.IPPROTO_IPV6,23,3)
    s.send(b'x'*1400)
    msg=raw.recv(2048)
    while not v4 and msg[0]>=128: # Skip neighbor advertisements.
        msg=raw.recv(2048)
    if v4: msg=msg[(msg[0]&15)*4:]
    assert msg[0:2]==(bytes([3,4]) if v4 else bytes([2,0])),msg[:8]
    assert struct.unpack('!I',msg[4:8])[0]==1280,msg[:8]
    raw.close()
    s.close()
print('PASS: IPv4 fragmentation, IPv4 and IPv6 MTU feedback')
"""


def test():
    spawn("client")
    spawn("backend")
    link("client", "front", "198.51.100.100", "198.51.100.20", "2001:db8:1::100", "2001:db8:1::20")
    link("backend", "back", "192.0.2.1", "192.0.2.10", "2001:db8:2::1", "2001:db8:2::10")
    cmd("ip", "link", "set", "back", "mtu", "1280")
    cmd("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    backend = start(inside("backend", "python3", "-c", server), stdout=subprocess.PIPE, text=True)
    assert backend.stdout.readline().strip() == "listening"
    pathlib.Path("xvs.yaml").write_text(config)
    with open("xvs.log", "w") as log:
        proc = start([binary, "--config", "xvs.yaml"], stdout=log, stderr=log)
        for _ in range(200):
            if "xvs started" in pathlib.Path("xvs.log").read_text():
                break
            if proc.poll() is not None:
                raise RuntimeError(pathlib.Path("xvs.log").read_text())
            time.sleep(.05)
        else:
            raise TimeoutError("xvs startup failed")
        print(cmd(*inside("client", "python3", "-c", packets)), end="")


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    try:
        test()
    finally:
        for child in reversed(processes):
            if child.poll() is None:
                child.terminate()
        for child in processes:
            try:
                child.wait(5)
            except subprocess.TimeoutExpired:
                child.kill()
