#!/usr/bin/env python3
"""lab-net.py: starts the lab's gateway VM and sample VM joined by a private cable.

    python3 lab/lab-net.py --gateway NAME --guest NAME [--guest-window] [--suspendable-guest]

The cable is a Unix datagram socket pair (raw Ethernet frames, one per datagram). One end goes to each VM through
`tart run --net-fd`. The two VMs share one private network that exists only inside this process: the host has no address
on it, there is no NAT and no route out. Neither VM gets a shared folder, clipboard or USB.

Prints READY once both `tart run` processes are up. Stops both VMs and exits when either one exits, or on SIGINT or SIGTERM.
With --suspendable-guest, SIGUSR1 requests suspension of the guest. Confirmed suspension stops only the gateway and
exits successfully, leaving the guest snapshot and the caller's host-side capture in place.
Exit 0 after a requested stop or verified suspension, 1 on unexpected VM exit, 2 on a usage error.
LAB_TART overrides the `tart` command.
Python 3.9, standard library only.
"""
import argparse
import json
import math
import os
import signal
import socket
import subprocess
import sys
import time

BUFFER_WANTED = 4 << 20
BUFFER_LEAST = 64 << 10

stop_requested = False
suspend_requested = False


def request_stop(_signum, _frame):
    global stop_requested
    stop_requested = True


def request_suspend(_signum, _frame):
    global suspend_requested
    suspend_requested = True


def raise_buffers(sock):
    """Asks for big buffers so a burst of frames is not dropped; takes the largest size the system accepts."""
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        size = BUFFER_WANTED
        while size >= BUFFER_LEAST:
            try:
                sock.setsockopt(socket.SOL_SOCKET, opt, size)
                break
            except OSError:
                size //= 2


def start_vm(tart, name, sock, headless, suspendable=False, stdout=None):
    cmd = [tart, "run", "--no-audio", "--no-clipboard", "--no-usb-accessories"]
    if headless:
        cmd.append("--no-graphics")
    if suspendable:
        cmd.append("--suspendable")
    cmd.append("--net-fd=%d" % sock.fileno())
    cmd.append(name)
    return subprocess.Popen(cmd, pass_fds=[sock.fileno()], stdin=subprocess.DEVNULL, stdout=stdout)


def shutdown(tart, names, procs, only_live=False):
    for i, name in enumerate(names):
        if only_live and (i >= len(procs) or procs[i].poll() is not None):
            continue
        try:
            subprocess.run([tart, "stop", name], timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (subprocess.SubprocessError, OSError):
            pass
    for p in procs:
        if p.poll() is None:
            p.terminate()
    deadline = time.monotonic() + 15
    for p in procs:
        while p.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        if p.poll() is None:
            p.kill()
            p.wait()


def suspension_state(tart, guest):
    try:
        result = subprocess.run([tart, "get", guest, "--format", "json"], timeout=5, check=True,
                                stdout=subprocess.PIPE)
        state = json.loads(result.stdout)["State"]
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError) as e:
        print(f"error: could not check Tart state: {e}", file=sys.stderr)
        return None
    return state


def start_suspension(tart, guest, timeout):
    print("SUSPENDING", flush=True)
    deadline = time.monotonic() + timeout
    try:
        subprocess.run([tart, "suspend", guest], timeout=5, check=True, stdout=sys.stderr)
    except subprocess.TimeoutExpired:
        # The request may have reached Tart before the command timed out.
        return deadline
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"error: Tart rejected suspension: {e}", file=sys.stderr)
        print("SUSPEND_FAILED request-rejected", flush=True)
        return None
    return deadline


def supervise(tart, guest_name, processes, suspendable, suspend_timeout):
    global suspend_requested
    gateway, guest = processes
    ready_at = time.monotonic() + 1
    ready = False
    suspend_deadline = None
    timed_out = False
    while True:
        if stop_requested and not suspendable:
            return 0
        guest_code = guest.poll()
        gateway_code = gateway.poll()
        if guest_code is not None:
            if suspend_deadline is not None:
                if guest_code == 0 and suspension_state(tart, guest_name) == "suspended":
                    gateway_failed = gateway.poll() is not None
                    if gateway_failed:
                        print("GATEWAY_FAILED", flush=True)
                    print("SUSPENDED", flush=True)
                    return 1 if gateway_failed else 0
                print("SUSPEND_FAILED guest-exited-without-confirmation", flush=True)
            elif suspendable:
                print("error: guest exited without a supervisor suspension request", file=sys.stderr)
            return 1

        now = time.monotonic()
        pending = suspend_deadline is not None
        if pending and now >= suspend_deadline and not timed_out:
            print("SUSPEND_UNCONFIRMED timeout", flush=True)
            timed_out = True
        if gateway_code is not None and (not pending or timed_out):
            if suspendable:
                print("GATEWAY_FAILED", flush=True)
            print("error: gateway exited unexpectedly", file=sys.stderr)
            return 1
        if stop_requested and (not pending or timed_out):
            return 0 if not pending else 1

        if not ready and now >= ready_at:
            print("READY", flush=True)
            ready = True
        if suspendable and ready and suspend_requested:
            suspend_requested = False
            if not pending and not stop_requested and gateway_code is None:
                suspend_deadline = start_suspension(tart, guest_name, suspend_timeout)
        time.sleep(0.1)


def main(argv):
    ap = argparse.ArgumentParser(prog="lab-net.py")
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--guest", required=True)
    ap.add_argument("--guest-window", action="store_true")
    ap.add_argument("--suspendable-guest", action="store_true", help="accept SIGUSR1 to suspend the guest")
    ap.add_argument("--suspend-timeout", type=float, default=30, metavar="SECONDS",
                    help="report unconfirmed suspension after this time (default: 30)")
    try:
        args = ap.parse_args(argv)
        if not math.isfinite(args.suspend_timeout) or args.suspend_timeout <= 0:
            ap.error("--suspend-timeout must be a positive finite number")
        if args.suspendable_guest and args.guest == args.gateway:
            ap.error("guest and gateway must be different VMs")
    except SystemExit as e:
        return 2 if e.code else 0
    tart = os.environ.get("LAB_TART", "tart")

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    if args.suspendable_guest:
        signal.signal(signal.SIGUSR1, request_suspend)

    gw_end, guest_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    raise_buffers(gw_end)
    raise_buffers(guest_end)
    procs = []
    names = [args.gateway, args.guest]
    # In opt-in mode stdout is reserved for supervisor messages, separate from Tart diagnostics.
    vm_stdout = sys.stderr if args.suspendable_guest else None
    try:
        with gw_end, guest_end:
            procs.append(start_vm(tart, args.gateway, gw_end, True, stdout=vm_stdout))
            procs.append(start_vm(tart, args.guest, guest_end, not args.guest_window,
                                  suspendable=args.suspendable_guest, stdout=vm_stdout))
        return supervise(tart, args.guest, procs, args.suspendable_guest, args.suspend_timeout)
    except OSError as e:
        print(f"error: Tart launcher failed: {e}", file=sys.stderr)
        return 1
    finally:
        # In opt-in mode check each process immediately before stopping it by name. The guest can
        # finish saving its state while we wait for the gateway to stop.
        shutdown(tart, names, procs, only_live=args.suspendable_guest)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
