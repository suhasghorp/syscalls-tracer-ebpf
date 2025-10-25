# eBPF Strace - System Call Tracer

An eBPF-based implementation of `strace -c` that provides system call statistics. Built using BCC (BPF Compiler Collection).

## Installation

```bash
sudo apt update
# Install BCC tools and Python bindings (NOT pre-installed)
sudo apt install -y bpfcc-tools python3-bpfcc libbpfcc
# Install Linux kernel headers (NOT pre-installed, required for eBPF compilation)
sudo apt install -y linux-headers-$(uname -r)
# Install compiler toolchain (may be partially installed)
sudo apt install -y clang llvm build-essential
```


### Step 3: Verify Installation
Check that BCC is installed correctly:
```bash
python3 -c "from bcc import BPF; print('BCC installed successfully')"
```
Expected output: `BCC installed successfully`

### Step 4: Check What's Installed (Optional)

```bash
# Check BCC packages
dpkg -l | grep -E '^ii\s+(bpfcc-tools|python3-bcc|libbpfcc)\b'

# Check kernel headers
dpkg -l | grep -E '^ii\s+linux-headers-'

# Check compiler tools
dpkg -l | grep -E '^ii\s+(clang|llvm)\b'
```

```

## Usage

### Basic: Trace a Command

```bash
sudo python3 ebpf_strace.py ls /tmp
```

### Trace a Command with Arguments

```bash
sudo python3 ebpf_strace.py ls -la /etc
```

```bash
sudo python3 ebpf_strace.py find /usr -name "*.py"
```

### Debug Mode

Show detailed syscall list with individual counts:

```bash
sudo python3 ebpf_strace.py --debug ls /tmp
```

### Get Help

```bash
python3 ebpf_strace.py --help
```

Or:

```bash
python3 ebpf_strace.py -h
```

![img.png](img.png)