#!/usr/bin/env python3
"""
eBPF-based strace -c implementation
Traces system calls and provides summary statistics similar to strace -c
"""

import sys
import os
import signal
import argparse
import time
import ctypes as ct
from bcc import BPF
from syscall_table import load_syscall_names, get_syscall_name

# eBPF program code
BPF_PROGRAM = """
// Structure to store syscall statistics
struct syscall_data {
    u64 count;
    u64 total_ns;
    u64 errors;
};

// Structure to track syscall entry
struct entry_data {
    u64 ts;
    u64 id;
};

// Maps
BPF_HASH(start, u64, struct entry_data);           // Track syscall entry (key: tid)
BPF_HASH(stats, u64, struct syscall_data);         // Aggregate stats (key: syscall_id)
BPF_ARRAY(target_pid, u32, 1);                     // PID to filter

// Syscall entry handler
TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    // Filter by target PID
    int key = 0;
    u32 *target = target_pid.lookup(&key);
    if (!target || *target != pid) {
        return 0;
    }

    // Store entry timestamp and syscall ID
    struct entry_data data = {};
    data.ts = bpf_ktime_get_ns();
    data.id = args->id;

    u64 tid_key = tid;
    start.update(&tid_key, &data);

    return 0;
}

// Syscall exit handler
TRACEPOINT_PROBE(raw_syscalls, sys_exit) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    // Filter by target PID
    int key = 0;
    u32 *target = target_pid.lookup(&key);
    if (!target || *target != pid) {
        return 0;
    }

    // Retrieve entry data
    u64 tid_key = tid;
    struct entry_data *entry = start.lookup(&tid_key);
    if (!entry) {
        return 0;
    }

    // Calculate duration
    u64 delta = bpf_ktime_get_ns() - entry->ts;
    u64 syscall_id = entry->id;

    // Update or create statistics
    struct syscall_data *stat = stats.lookup(&syscall_id);
    if (stat) {
        stat->count++;
        stat->total_ns += delta;
        if (args->ret < 0) {
            stat->errors++;
        }
    } else {
        struct syscall_data new_stat = {};
        new_stat.count = 1;
        new_stat.total_ns = delta;
        new_stat.errors = (args->ret < 0) ? 1 : 0;
        stats.update(&syscall_id, &new_stat);
    }

    // Clean up entry
    start.delete(&tid_key);

    return 0;
}
"""

# Global variables
b = None
traced_pid = None
child_process = None
debug_mode = False

def signal_handler(signum, frame):
    """Handle Ctrl+C and print summary"""
    print_summary()
    if child_process:
        child_process.terminate()
        child_process.wait()
    sys.exit(0)

# Load syscall names at module level
SYSCALL_NAMES = load_syscall_names()

def print_summary():
    """Print strace -c style summary"""
    if not b:
        return

    stats_map = b["stats"]

    # Collect all statistics
    syscall_stats = []
    total_calls = 0
    total_errors = 0
    total_time_ns = 0

    for k, v in stats_map.items():
        syscall_id = k.value
        count = v.count
        total_ns = v.total_ns
        errors = v.errors

        total_calls += count
        total_errors += errors
        total_time_ns += total_ns

        syscall_stats.append({
            'id': syscall_id,
            'count': count,
            'total_ns': total_ns,
            'errors': errors
        })

    if total_calls == 0:
        print("\nNo system calls traced.")
        return

    # Calculate percentages and format data
    for stat in syscall_stats:
        stat['pct_time'] = (stat['total_ns'] / total_time_ns * 100) if total_time_ns > 0 else 0
        stat['seconds'] = stat['total_ns'] / 1e9
        stat['usecs_per_call'] = (stat['total_ns'] / 1000) / stat['count']
        stat['name'] = get_syscall_name(stat['id'], SYSCALL_NAMES)

    # Sort by time percentage (descending)
    syscall_stats.sort(key=lambda x: x['pct_time'], reverse=True)

    # Debug mode: show all syscalls with their counts
    if debug_mode:
        print("\n=== Debug: Syscall Details ===")
        sorted_by_name = sorted(syscall_stats, key=lambda x: x['name'])
        for stat in sorted_by_name:
            print(f"{stat['name']:20} count={stat['count']:4} errors={stat['errors']}")
        print()

    # Print header
    print("\n% time     seconds  usecs/call     calls    errors syscall")
    print("------ ----------- ----------- --------- --------- ----------------")

    # Print each syscall
    for stat in syscall_stats:
        print(f"{stat['pct_time']:6.2f} {stat['seconds']:11.6f} {stat['usecs_per_call']:11.0f} "
              f"{stat['count']:9} {stat['errors']:9} {stat['name']}")

    # Print totals
    print("------ ----------- ----------- --------- --------- ----------------")
    total_seconds = total_time_ns / 1e9
    print(f"100.00 {total_seconds:11.6f}             {total_calls:9} {total_errors:9} total")

def main():
    global b, traced_pid, child_process, debug_mode

    parser = argparse.ArgumentParser(
        description='eBPF-based strace -c implementation',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
    %(prog)s ls -la           # trace a command
    %(prog)s -p 1234          # trace existing process
        """
    )

    parser.add_argument('-p', '--pid', type=int, help='trace process with this PID')
    parser.add_argument('--debug', action='store_true', help='show detailed syscall list (not just summary)')
    parser.add_argument('command', nargs=argparse.REMAINDER, help='command and arguments to trace')

    args = parser.parse_args()

    # Set debug mode
    debug_mode = args.debug

    # Check for root privileges
    if os.geteuid() != 0:
        print("Error: This program requires root privileges", file=sys.stderr)
        sys.exit(1)

    # Validate that either -p or command is provided (but not both)
    if args.pid and args.command:
        print("Error: Cannot specify both -p/--pid and command", file=sys.stderr)
        sys.exit(1)

    if not args.pid and not args.command:
        print("Error: Must specify either -p/--pid or a command to trace", file=sys.stderr)
        parser.print_help()
        sys.exit(1)

    # Load BPF program first (before starting any process)
    try:
        # Suppress duplicate address space warnings from kernel headers
        cflags = ["-Wno-duplicate-decl-specifier"]
        b = BPF(text=BPF_PROGRAM, cflags=cflags)
    except Exception as e:
        print(f"Error loading BPF program: {e}", file=sys.stderr)
        sys.exit(1)

    # Determine target PID
    if args.pid:
        traced_pid = args.pid
        # Set target PID in BPF map
        target_pid_map = b["target_pid"]
        target_pid_map[ct.c_int(0)] = ct.c_uint(traced_pid)
        print(f"Tracing PID {traced_pid}... Press Ctrl+C to see summary")
    else:
        # Fork the process to ensure we don't miss any syscalls
        print(f"Starting process: {' '.join(args.command)}")

        # Create a pipe for synchronization
        read_fd, write_fd = os.pipe()

        pid = os.fork()
        if pid == 0:
            # Child process
            os.close(write_fd)
            # Wait for parent to set up tracing
            os.read(read_fd, 1)
            os.close(read_fd)
            # Execute the command
            os.execvp(args.command[0], args.command)
        else:
            # Parent process
            os.close(read_fd)
            traced_pid = pid

            # Set target PID in BPF map
            target_pid_map = b["target_pid"]
            target_pid_map[ct.c_int(0)] = ct.c_uint(traced_pid)

            print(f"Tracing PID {traced_pid}...")

            # Signal child to continue
            os.write(write_fd, b'1')
            os.close(write_fd)

            # Track the child process
            child_process = type('obj', (object,), {
                'pid': pid,
                'wait': lambda self: os.waitpid(pid, 0),
                'terminate': lambda self: os.kill(pid, signal.SIGTERM)
            })()

    # Setup signal handler
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Wait for process to complete or user interrupt
    if child_process:
        try:
            child_process.wait()
            print_summary()
        except KeyboardInterrupt:
            signal_handler(None, None)
    else:
        # Attach mode - wait for interrupt
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            signal_handler(None, None)

if __name__ == '__main__':
    main()
