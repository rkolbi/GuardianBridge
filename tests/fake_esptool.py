"""Stand-in for esptool in tests/test_firmware.py: the radio's flash is the file $FAKE_FLASH.
Accepts the same arguments the updater gives esptool. $FAKE_ESPTOOL_FAIL_WRITES failed writes first."""
import os
import sys

args = sys.argv[1:]
opts = {}
while args and args[0].startswith("--"):
    opts[args[0]] = args[1]
    args = args[2:]
assert opts.get("--chip") and opts.get("--port") and opts.get("--before") == "default-reset", opts
flash = os.environ["FAKE_FLASH"]
log = os.environ.get("FAKE_ESPTOOL_LOG")
if log:
    with open(log, "a") as f:
        f.write(" ".join(args) + "\n")
cmd = args[0]
if cmd == "read-flash":
    offset, size, out = int(args[1], 16), int(args[2], 16), args[3]
    with open(flash, "rb") as f:
        f.seek(offset)
        data = f.read(size)
    with open(out, "wb") as f:
        f.write(data)
    print("Read 100 % done")
elif cmd == "write-flash":
    counter = os.environ.get("FAKE_ESPTOOL_FAIL_WRITES_FILE")
    if counter and os.path.exists(counter):
        left = int(open(counter).read() or 0)
        if left > 0:
            open(counter, "w").write(str(left - 1))
            print("A fatal error occurred: Failed to write to target RAM")
            sys.exit(2)
    offset, path = int(args[1], 16), args[2]
    data = open(path, "rb").read()
    with open(flash, "r+b") as f:
        f.seek(offset)
        for i in range(0, len(data), 4096):
            f.write(data[i:i + 4096])
            print(f"\rWriting at {hex(offset + i)} ({int((i + 4096) * 100 / len(data)) if data else 100} %)", end="")
    print("\nHash of data verified.")
else:
    print(f"unknown command {cmd}")
    sys.exit(2)
