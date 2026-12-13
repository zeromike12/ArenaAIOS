#!/usr/bin/env python3
"""Fail-closed integrity gate for genuine ArenaOS product guest evidence."""
import argparse, hashlib, json, os, pathlib, re, sys

CASES={"success":("PASS",33,"ARENA-KERNEL TEST_PASS"),"failure":("FAILED",35,"ARENA-KERNEL TEST_FAIL intentional"),
       "panic":("PANIC",63,"ARENA-KERNEL PANIC"),"hang":("TIMEOUT",124,"ARENA-KERNEL TEST_HANG entered"),
       "malformed":("REJECTED",35,"ARENA-KERNEL HANDOFF_REJECT version"),"normal":("NORMAL_READY",None,"ARENA-KERNEL normal_boot=ready")}
QUICK={"success":CASES["success"]}
HASH=re.compile(r"^[0-9a-f]{64}$")

def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""): h.update(b)
 return h.hexdigest()
def check(root,commit,mode):
 expected=CASES if mode=="full" else QUICK; errors=[]; receipts={}
 paths=sorted((root).glob("*.json"))
 for path in paths:
  if path.name in ("product-summary.json",): continue
  try:r=json.loads(path.read_text())
  except Exception as e:errors.append(f"invalid receipt {path.name}: {e}");continue
  name=r.get("case")
  if name!=path.stem:errors.append(f"receipt filename/case mismatch {path.name}");continue
  if name in receipts:errors.append(f"duplicate case {name}");continue
  receipts[name]=r
 if set(receipts)!=set(expected):errors.append(f"case set mismatch expected={sorted(expected)} actual={sorted(receipts)}")
 for name,(want,exit_code,marker) in expected.items():
  r=receipts.get(name)
  if not r:continue
  if r.get("classification")!=want: errors.append(f"{name}: classification mismatch")
  if r.get("expected")!=want: errors.append(f"{name}: expected verdict mismatch")
  if name=="normal":
   if r.get("qemu_exit_code") not in (0,-15) or r.get("stopped_for_ready") is not True or r.get("timed_out") is not False:errors.append("normal: QEMU did not stop cleanly after READY")
  elif r.get("qemu_exit_code")!=exit_code: errors.append(f"{name}: exit code mismatch")
  if name!="normal" and r.get("timed_out")!=(name=="hang"):errors.append(f"{name}: timeout state mismatch")
  if name!="normal" and r.get("stopped_for_ready") is not False:errors.append(f"{name}: unexpected host-stopped normal image marker")
  if r.get("commit_sha")!=commit:errors.append(f"{name}: stale commit identity")
  if r.get("backend_actual")!="tcg" or r.get("backend_requested")!="tcg":errors.append(f"{name}: backend mismatch")
  for key in ("image_sha256","boot_sha256","kernel_sha256","serial_sha256","firmware_sha256"):
   if not HASH.fullmatch(str(r.get(key,""))):errors.append(f"{name}: invalid/missing {key}")
  serial=pathlib.Path(r.get("serial_path",""));serial=serial if serial.is_absolute() else root/serial
  try:
   if sha(serial)!=r.get("serial_sha256"): errors.append(f"{name}: serial artifact hash mismatch")
   lines=[x.strip().replace("\r","") for x in serial.read_text(errors="replace").splitlines()]
   if lines.count("ARENA-KERNEL entry post_exit_boot_services=true")!=1:errors.append(f"{name}: kernel entry marker missing/duplicate")
   if lines.count(marker)!=1:errors.append(f"{name}: expected marker missing/duplicate")
   exclusive={"ARENA-KERNEL TEST_PASS","ARENA-KERNEL TEST_FAIL intentional","ARENA-KERNEL PANIC","ARENA-KERNEL TEST_HANG entered"}
   if any(lines.count(m) for m in exclusive-{marker}):errors.append(f"{name}: contradictory verdict markers")
   if name in ("success","failure","panic","hang","normal") and lines.count("ARENA-KERNEL HANDOFF_VALID version=1")!=1:errors.append(f"{name}: valid handoff marker missing/duplicate")
   if name in ("success","failure","panic","hang","normal") and lines.count("ARENA-KERNEL MEMORY_MAP_VALID")!=1:errors.append(f"{name}: memory-map validation marker missing/duplicate")
   if name in ("success","failure","panic","hang","normal") and lines.count("ARENA-KERNEL FRAMEBUFFER_VALID")+lines.count("ARENA-KERNEL FRAMEBUFFER_UNAVAILABLE")!=1:errors.append(f"{name}: framebuffer metadata marker missing/duplicate")
   if name=="malformed" and "ARENA-KERNEL HANDOFF_VALID version=1" in lines:errors.append("malformed: contradictory valid handoff marker")
   if name=="success" and (lines.count("ARENA-BOOT TEST_STALE_MAP invalidate-key")!=1 or lines.count("ARENA-BOOT EBS_STALE_RETRY_PASS")!=1 or "ARENA-BOOT EBS_STALE_RETRY_FAIL unexpected-first-key-success" in lines):errors.append("success: stale memory-map retry was not proven")
  except OSError as e: errors.append(f"{name}: serial log unavailable: {e}")
  image=pathlib.Path(r.get("image_path",""));image=image if image.is_absolute() else root/image;meta=image.with_suffix(image.suffix+".json")
  try:
   m=json.loads(meta.read_text())
   if sha(image)!=r.get("image_sha256") or sha(image)!=m.get("image_sha256"):errors.append(f"{name}: stale/incorrect image hash")
   if m.get("case")!=name:errors.append(f"{name}: wrong image case identity")
   if m.get("boot_sha256")!=r.get("boot_sha256") or m.get("kernel_sha256")!=r.get("kernel_sha256"):errors.append(f"{name}: image component identity mismatch")
   bp=pathlib.Path(m["boot_path"]);kp=pathlib.Path(m["kernel_path"]);bp=bp if bp.is_absolute() else root/bp;kp=kp if kp.is_absolute() else root/kp
   if sha(bp)!=m["boot_sha256"] or sha(kp)!=m["kernel_sha256"]:errors.append(f"{name}: stale boot/kernel binary")
  except Exception as e:errors.append(f"{name}: image evidence unavailable/invalid: {e}")
 summary={"schema_version":1,"phase":"P00","mode":mode,"commit_sha":commit,"overall":"FAIL" if errors else "PASS","case_count":len(receipts),"cases":{k:{"expected":v[0],"classification":receipts[k].get("classification") if k in receipts else "NOT_RUN","qemu_exit_code":receipts[k].get("qemu_exit_code") if k in receipts else None,"duration_ms":receipts[k].get("duration_ms") if k in receipts else None,"image_sha256":receipts[k].get("image_sha256") if k in receipts else None,"serial_sha256":receipts[k].get("serial_sha256") if k in receipts else None} for k,v in expected.items()},"errors":errors}
 return summary

def self_test():
 # Host-only synthetic integrity regression tests; they are not guest/product evidence.
 import tempfile, shutil
 with tempfile.TemporaryDirectory() as td:
  root=pathlib.Path(td); imgdir=root/"images";imgdir.mkdir();image=imgdir/"image.img";boot=root/"boot.efi";kernel=root/"kernel.elf";serial=root/"serial.log"
  boot.write_bytes(b"synthetic boot");kernel.write_bytes(b"synthetic kernel");image.write_bytes(b"synthetic image")
  serial.write_text("ARENA-KERNEL entry post_exit_boot_services=true\nARENA-KERNEL HANDOFF_VALID version=1\nARENA-KERNEL MEMORY_MAP_VALID\nARENA-KERNEL FRAMEBUFFER_UNAVAILABLE\nARENA-KERNEL TEST_PASS\nARENA-BOOT TEST_STALE_MAP invalidate-key\nARENA-BOOT EBS_STALE_RETRY_PASS\n")
  meta={"case":"success","image_sha256":sha(image),"boot_path":str(boot),"boot_sha256":sha(boot),"kernel_path":str(kernel),"kernel_sha256":sha(kernel)}
  image.with_suffix(".img.json").write_text(json.dumps(meta))
  good={"case":"success","expected":"PASS","classification":"PASS","qemu_exit_code":33,"commit_sha":"synthetic","backend_actual":"tcg","backend_requested":"tcg","image_path":str(image),"image_sha256":sha(image),"boot_sha256":sha(boot),"kernel_sha256":sha(kernel),"serial_path":str(serial),"serial_sha256":sha(serial),"firmware_sha256":"a"*64,"timed_out":False,"stopped_for_ready":False}
  (root/"success.json").write_text(json.dumps(good))
  assert check(root,"synthetic","quick")["overall"]=="PASS"
  serial.write_text(serial.read_text()+"ARENA-KERNEL TEST_FAIL intentional\n");good["serial_sha256"]=sha(serial);(root/"success.json").write_text(json.dumps(good))
  assert any("contradictory verdict markers" in e for e in check(root,"synthetic","quick")["errors"])
  serial.write_text("ARENA-KERNEL entry post_exit_boot_services=true\nARENA-KERNEL HANDOFF_VALID version=1\nARENA-KERNEL MEMORY_MAP_VALID\nARENA-KERNEL FRAMEBUFFER_UNAVAILABLE\nARENA-KERNEL TEST_PASS\nARENA-BOOT TEST_STALE_MAP invalidate-key\nARENA-BOOT EBS_STALE_RETRY_PASS\n");good["serial_sha256"]=sha(serial)
  (root/"success.json").unlink()
  assert any("case set mismatch" in e for e in check(root,"synthetic","quick")["errors"])
  (root/"success.json").write_text(json.dumps(good));(root/"copy.json").write_text(json.dumps(good))
  assert check(root,"synthetic","quick")["overall"]=="FAIL"; (root/"copy.json").unlink()
  wrong=dict(good,classification="FAILED",qemu_exit_code=35);(root/"success.json").write_text(json.dumps(wrong))
  assert any("classification mismatch" in e for e in check(root,"synthetic","quick")["errors"])
  (root/"success.json").write_text(json.dumps(good));image.write_bytes(b"stale swapped image")
  assert any("stale/incorrect image hash" in e for e in check(root,"synthetic","quick")["errors"])
  image.write_bytes(b"synthetic image");meta["case"]="failure";image.with_suffix(".img.json").write_text(json.dumps(meta))
  assert any("wrong image case identity" in e for e in check(root,"synthetic","quick")["errors"])
 print("product-summary HOST SYNTHETIC regressions PASS: missing, duplicate, wrong result, stale artifact, wrong image rejected; not guest evidence")

def main():
 p=argparse.ArgumentParser();p.add_argument("directory",nargs="?",default="out/qualification/product");p.add_argument("--mode",choices=("quick","full"),default="full");p.add_argument("--self-test",action="store_true");a=p.parse_args()
 if a.self_test:
  self_test();return 0
 root=pathlib.Path(a.directory);commit=os.environ.get("GITHUB_SHA") or __import__("subprocess").check_output(["git","rev-parse","HEAD"],text=True).strip()
 result=check(root,commit,a.mode);root.mkdir(parents=True,exist_ok=True)
 summary_path=root/"product-summary.json";summary_path.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
 # Hash every evidence file including receipts/logs/images' metadata, summary separately.
 entries=[]
 for f in sorted(root.rglob("*")):
  if not f.is_file() or f.name=="product-hashes.sha256":continue
  entries.append(f"{sha(f)}  {f.relative_to(root)}")
 (root/"product-hashes.sha256").write_text("\n".join(entries)+"\n")
 print(json.dumps(result,indent=2))
 return 0 if result["overall"]=="PASS" else 1
if __name__=="__main__":sys.exit(main())
