#!/usr/bin/env python3
"""Run and machine-qualify an actual ArenaOS image under QEMU/OVMF TCG."""
import hashlib, json, os, pathlib, shutil, subprocess, sys, time

CASE, IMAGE, BUDGET_MS, OUT = sys.argv[1], pathlib.Path(sys.argv[2]), int(sys.argv[3]), pathlib.Path(sys.argv[4])
EXPECTED = {"success":"PASS","failure":"FAILED","panic":"PANIC","hang":"TIMEOUT","malformed":"REJECTED","normal":"NORMAL_READY"}
if CASE not in EXPECTED: raise SystemExit(f"unknown product case: {CASE}")
OUT.mkdir(parents=True,exist_ok=True)
OUT=OUT.resolve()
IMAGE=IMAGE.resolve()

def sha(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""): h.update(block)
    return h.hexdigest()

def fail(msg):
    print(f"product guest FAIL case={CASE}: {msg}",file=sys.stderr)
    for label,var in (("serial",globals().get("serial")),("qemu-stderr",globals().get("stderr")),("debugcon",globals().get("debug"))):
        try:
            p=pathlib.Path(var)
            if p.is_file(): print(f"--- {label} ({p}) ---\n"+p.read_text(errors="replace")[-1800:],file=sys.stderr)
        except Exception: pass
    raise SystemExit(1)
if not IMAGE.is_file(): fail(f"image missing: {IMAGE}")
sidecar=IMAGE.with_suffix(IMAGE.suffix+".json")
try: manifest=json.loads(sidecar.read_text())
except Exception as e: fail(f"missing/invalid image identity sidecar: {e}")
image_sha=sha(IMAGE)
if manifest.get("case") != CASE or manifest.get("image_sha256") != image_sha: fail("incorrect or stale image identity")
try:
    if pathlib.Path(manifest.get("image_path","")).as_posix() != IMAGE.relative_to(OUT).as_posix(): fail("image path does not match requested product case")
except ValueError: fail("image is outside the product evidence root")
for field in ("boot_path","kernel_path"):
    p=pathlib.Path(manifest.get(field,""));p=p if p.is_absolute() else OUT/p
    if not p.is_file() or sha(p)!=manifest.get(field.replace("_path","_sha256")): fail(f"incorrect/stale {field}")
qemu=os.environ.get("QEMU_BIN","qemu-system-x86_64")
if not shutil.which(qemu): fail(f"QEMU not found: {qemu}")
firmware=os.environ.get("OVMF_CODE")
if not firmware:
    candidates=["/usr/share/OVMF/OVMF_CODE.fd","/usr/share/OVMF/OVMF_CODE_4M.fd","/usr/share/edk2/ovmf/OVMF_CODE.fd","/usr/share/ovmf/OVMF_CODE.fd"]
    firmware=next((p for p in candidates if pathlib.Path(p).is_file()),None)
if not firmware: fail("OVMF code image not found")
vars_template=os.environ.get("OVMF_VARS")
if not vars_template:
    p=pathlib.Path(firmware); maybe=p.with_name(p.name.replace("CODE","VARS")); vars_template=str(maybe) if maybe.is_file() else None
work=OUT/"raw"; work.mkdir(parents=True,exist_ok=True)
serial=work/f"serial-{CASE}.log"; stderr=work/f"qemu-{CASE}.stderr"; debug=work/f"debugcon-{CASE}.log"
for p in (serial,stderr,debug): p.unlink(missing_ok=True)
fwvars=work/f"OVMF_VARS-{CASE}.fd"
if vars_template:
    shutil.copyfile(vars_template,fwvars)
    fwargs=["-drive",f"if=pflash,format=raw,readonly=on,file={firmware}","-drive",f"if=pflash,format=raw,file={fwvars}"]
else: fwargs=["-bios",firmware]
cmd=[qemu,*fwargs,"-machine","pc,accel=tcg","-cpu","max","-smp","1","-m","256M","-display","none","-serial",f"file:{serial}","-debugcon",f"file:{debug}","-global","isa-debugcon.iobase=0x402","-drive",f"format=raw,file={IMAGE},if=ide","-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-net","none","-no-reboot"]
start=time.monotonic_ns(); timed_out=False; stopped_for_ready=False
with open(stderr,"wb") as err:
    if CASE=="normal":
        p=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=err)
        deadline=time.monotonic()+BUDGET_MS/1000
        while time.monotonic()<deadline and p.poll() is None:
            content=serial.read_text(errors="replace") if serial.exists() else ""
            if "ARENA-KERNEL normal_boot=ready" in content:
                p.terminate(); stopped_for_ready=True; break
            time.sleep(.025)
        if stopped_for_ready:
            try: rc=p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill();p.wait();timed_out=True;rc=p.returncode
        else:
            if p.poll() is None:
                p.kill();timed_out=True
            p.wait();rc=p.returncode
    else:
        try:
            result=subprocess.run(cmd,stdout=subprocess.DEVNULL,stderr=err,timeout=BUDGET_MS/1000,check=False)
            rc=result.returncode
        except subprocess.TimeoutExpired:
            timed_out=True; rc=124
elapsed=(time.monotonic_ns()-start)//1_000_000
text=serial.read_text(errors="replace") if serial.exists() else ""
lines=[line.strip().replace("\r","") for line in text.splitlines()]
def exactly(line): return lines.count(line)==1
markers={
 "entry":"ARENA-KERNEL entry post_exit_boot_services=true",
 "handoff":"ARENA-KERNEL HANDOFF_VALID version=1",
 "pass":"ARENA-KERNEL TEST_PASS",
 "failure":"ARENA-KERNEL TEST_FAIL intentional",
 "panic":"ARENA-KERNEL PANIC",
 "hang":"ARENA-KERNEL TEST_HANG entered",
 "malformed":"ARENA-KERNEL HANDOFF_REJECT version",
 "ready":"ARENA-KERNEL normal_boot=ready",
 "memory_map":"ARENA-KERNEL MEMORY_MAP_VALID",
 "framebuffer":"ARENA-KERNEL FRAMEBUFFER_VALID",
 "no_framebuffer":"ARENA-KERNEL FRAMEBUFFER_UNAVAILABLE",
}
classification="UNEXPECTED"
metadata_ok=CASE=="malformed" or (exactly(markers["handoff"]) and exactly(markers["memory_map"]) and lines.count(markers["framebuffer"])+lines.count(markers["no_framebuffer"])==1)
if not exactly(markers["entry"]): classification="UNEXPECTED"
elif not metadata_ok: classification="UNEXPECTED"
elif CASE=="success" and rc==33 and exactly(markers["handoff"]) and exactly(markers["pass"]) and lines.count("ARENA-BOOT TEST_STALE_MAP invalidate-key")==1 and lines.count("ARENA-BOOT EBS_STALE_RETRY_PASS")==1 and "ARENA-BOOT EBS_STALE_RETRY_FAIL unexpected-first-key-success" not in lines and not any(x in lines for x in (markers["failure"],markers["panic"],markers["hang"])): classification="PASS"
elif CASE=="failure" and rc==35 and exactly(markers["handoff"]) and exactly(markers["failure"]) and not any(x in lines for x in (markers["pass"],markers["panic"],markers["hang"])): classification="FAILED"
elif CASE=="panic" and rc==63 and exactly(markers["handoff"]) and exactly(markers["panic"]) and not any(x in lines for x in (markers["pass"],markers["failure"],markers["hang"])): classification="PANIC"
elif CASE=="hang" and timed_out and rc==124 and exactly(markers["handoff"]) and exactly(markers["hang"]) and not any(x in lines for x in (markers["pass"],markers["failure"],markers["panic"])): classification="TIMEOUT"
elif CASE=="malformed" and rc==35 and exactly(markers["entry"]) and exactly(markers["malformed"]) and markers["handoff"] not in lines: classification="REJECTED"
elif CASE=="normal" and stopped_for_ready and exactly(markers["handoff"]) and exactly(markers["ready"]) and rc in (0,-15): classification="NORMAL_READY"
expected=EXPECTED[CASE]
# Serial evidence must explicitly prove that kernel entry followed ExitBootServices.
receipt={"schema_version":1,"product":"ArenaOS P00","case":CASE,"expected":expected,"classification":classification,
 "commit_sha":os.environ.get("GITHUB_SHA") or subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip(),
 "backend_requested":"tcg","backend_actual":"tcg","machine":"pc,accel=tcg,cpu=max,smp=1,mem=256M",
 "qemu_version":subprocess.check_output([qemu,"--version"],text=True).splitlines()[0],"firmware_sha256":sha(firmware),
 "image_path":IMAGE.relative_to(OUT).as_posix(),"image_sha256":image_sha,"boot_sha256":manifest["boot_sha256"],"kernel_sha256":manifest["kernel_sha256"],
 "serial_path":serial.relative_to(OUT).as_posix(),"serial_sha256":sha(serial) if serial.exists() else None,"stderr_path":stderr.relative_to(OUT).as_posix(),"debugcon_path":debug.relative_to(OUT).as_posix(),
 "qemu_exit_code":rc,"timed_out":timed_out,"stopped_for_ready":stopped_for_ready,"duration_ms":elapsed,"timeout_budget_ms":BUDGET_MS,"command":cmd}
(OUT/f"{CASE}.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
print(f"product case={CASE} verdict={classification} qemu_exit={rc} duration_ms={elapsed} image_sha256={image_sha}")
if classification!=expected: fail(f"expected {expected}, got {classification}; serial={serial}")
