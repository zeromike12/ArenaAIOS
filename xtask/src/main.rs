use std::{env, fs, path::Path, process::{Command,ExitCode}, time::Instant};
fn main()->ExitCode { match run(){Ok(())=>ExitCode::SUCCESS,Err(e)=>{eprintln!("xtask: {e}");ExitCode::FAILURE}} }
fn run()->Result<(),String>{
 let cmd=env::args().nth(1).unwrap_or_else(||"help".into());let started=Instant::now();
 let result=match cmd.as_str(){
  "doctor"=>exec("bash", &["tools/doctor.sh"]),
  "build"=>build_normal(),
  "run"=>{build_normal()?;guest("normal","out/qualification/product/images/normal.img",5000)?;Ok(())},
  "quick"=>{host_tests()?;build_normal()?;build_kernel("test-guest","success")?;build_loader("test-stale-map","success")?;build_image("success")?;guest("success","out/qualification/product/images/success.img",10000)?;validate_product_receipts_mode("quick")},
  "guest"=>qualify_guest(),
  "accept"=>{host_tests()?;qualify_guest()},
  _=>{println!("ArenaOS engineering commands: doctor | build | run | quick | guest | accept");Ok(())}
 };
 if cmd=="accept"{
  record_time("accept_wall_ms",started.elapsed().as_millis());
  if result.is_ok(){validate_product_receipts_mode("full")}else{result}
 }else{result}
}
fn exec(program:&str,args:&[&str])->Result<(),String>{let status=Command::new(program).args(args).status().map_err(|e|format!("start {program}: {e}"))?;if status.success(){Ok(())}else{Err(format!("{program} {args:?} failed: {status}"))}}
fn cargo(args:&[&str])->Result<(),String>{exec("cargo",args)}
fn cargo_kernel(args:&[&str])->Result<(),String>{
 let status=Command::new("cargo").args(args).env("RUSTFLAGS","-C relocation-model=static -C link-arg=-Tkernel/linker.ld").status().map_err(|e|format!("start cargo: {e}"))?;
 if status.success(){Ok(())}else{Err(format!("cargo kernel build {args:?} failed: {status}"))}
}
fn host_tests()->Result<(),String>{cargo(&["test","--locked","-p","arena-boot-abi"])?;exec("python3", &["tools/product-summary.py","--self-test","--mode","quick"])}
fn build_kernel(features:&str,label:&str)->Result<(),String>{
 let mut args=vec!["build","--locked","--release","--target","x86_64-unknown-none","-p","arena-kernel"];
 let feat=if features.is_empty(){String::new()}else{features.to_owned()};
 if !feat.is_empty(){args.push("--features");args.push(&feat)}
 let started=Instant::now();cargo_kernel(&args)?;record_time(&format!("compile_{label}_ms"),started.elapsed().as_millis());
 let elf=Command::new("readelf").args(["-h","target/x86_64-unknown-none/release/arena-kernel"]).output().map_err(|e|e.to_string())?;
 let header=String::from_utf8_lossy(&elf.stdout);
 if !elf.status.success() || !header.contains("Class:") || !header.contains("ELF64") || !header.contains("Type:") || !header.contains("EXEC") || !header.contains("Advanced Micro Devices X86-64") {return Err(format!("kernel ELF must be ELF64 x86-64 ET_EXEC; readelf says: {header}"))}
 fs::create_dir_all("out/bin").map_err(|e|e.to_string())?;
 fs::copy("target/x86_64-unknown-none/release/arena-kernel",format!("out/bin/kernel-{label}.elf")).map_err(|e|e.to_string())?;
 Ok(())
}
fn build_loader(feature:&str,label:&str)->Result<(),String>{
 let mut args=vec!["build","--locked","--release","--target","x86_64-unknown-uefi","-p","arena-boot"];
 let feature=if feature.is_empty(){String::new()}else{feature.to_owned()};
 if !feature.is_empty(){args.push("--features");args.push(&feature)}
 cargo(&args)?;
 fs::create_dir_all("out/bin").map_err(|e|e.to_string())?;
 let candidates=["target/x86_64-unknown-uefi/release/arena-boot.efi","target/x86_64-unknown-uefi/release/arena_boot.efi"];
 let source=candidates.iter().find(|p|Path::new(p).is_file()).ok_or_else(||"UEFI linker output arena-boot.efi not found".to_string())?;
 fs::copy(source,format!("out/bin/boot-{label}.efi")).map_err(|e|e.to_string())?;
 Ok(())
}
fn build_image(label:&str)->Result<(),String>{
 let boot_src=match label {"malformed"=>"out/bin/boot-malformed.efi","success"=>"out/bin/boot-success.efi",_=>"out/bin/boot-normal.efi"};
 let kernel_src=format!("out/bin/kernel-{label}.elf");let root=Path::new("out/qualification/product");
 let imgdir=root.join("images");let bindir=root.join("bin");fs::create_dir_all(&imgdir).map_err(|e|e.to_string())?;fs::create_dir_all(&bindir).map_err(|e|e.to_string())?;
 let boot_name=match label {"malformed"=>"boot-malformed.efi","success"=>"boot-success.efi",_=>"boot-normal.efi"};
 let boot=bindir.join(boot_name);let kernel=bindir.join(format!("kernel-{label}.elf"));
 fs::copy(boot_src,&boot).map_err(|e|e.to_string())?;fs::copy(&kernel_src,&kernel).map_err(|e|e.to_string())?;
 let image=imgdir.join(format!("{label}.img"));let boot_s=boot.to_string_lossy().to_string();let kernel_s=kernel.to_string_lossy().to_string();let image_s=image.to_string_lossy().to_string();
 let started=Instant::now();exec("bash",&["tools/mkimage.sh",boot_s.as_str(),kernel_s.as_str(),image_s.as_str()])?;
 let meta=format!("{image_s}.json");
 let rel_image=format!("images/{label}.img");let rel_boot=format!("bin/{boot_name}");let rel_kernel=format!("bin/kernel-{label}.elf");
 let status=Command::new("python3").args(["-c","import hashlib,json,sys; h=lambda p:hashlib.sha256(open(p,'rb').read()).hexdigest(); json.dump({'case':sys.argv[1],'image_path':sys.argv[6],'image_sha256':h(sys.argv[2]),'boot_path':sys.argv[7],'boot_sha256':h(sys.argv[3]),'kernel_path':sys.argv[8],'kernel_sha256':h(sys.argv[4])},open(sys.argv[5],'w'),indent=2)",label,image_s.as_str(),boot_s.as_str(),kernel_s.as_str(),meta.as_str(),rel_image.as_str(),rel_boot.as_str(),rel_kernel.as_str()]).status().map_err(|e|e.to_string())?;
 if !status.success(){return Err("image metadata write failed".into())}
 record_time(&format!("image_{label}_ms"),started.elapsed().as_millis());Ok(())
}
fn record_time(name:&str,ms:u128){let path="out/qualification/product/timings.env";let _=fs::create_dir_all("out/qualification/product");let mut data=fs::read_to_string(path).unwrap_or_default();data.push_str(&format!("{name}={ms}\n"));let _=fs::write(path,data);}
fn build_normal()->Result<(),String>{fs::create_dir_all("out/qualification/product").map_err(|e|e.to_string())?;build_kernel("","normal")?;build_loader("","normal")?;build_image("normal")}
fn guest(case:&str,image:&str,timeout_ms:u64)->Result<(),String>{exec("python3",&["tools/product-guest.py",case,image,&timeout_ms.to_string(),"out/qualification/product"])}
fn qualify_guest()->Result<(),String>{
 fs::create_dir_all("out/qualification/product").map_err(|e|e.to_string())?;
 fs::create_dir_all("out/qualification/product").map_err(|e|e.to_string())?;
 build_normal()?;
 let warm=Instant::now();cargo_kernel(&["build","--locked","--release","--target","x86_64-unknown-none","-p","arena-kernel"])?;
 record_time("compile_normal_warm_ms",warm.elapsed().as_millis());
 // Test success image and loader are shared where possible; each behavior-changing kernel build is distinct.
 build_kernel("test-guest","success")?; build_loader("test-stale-map","success")?;build_image("success")?;
 guest("success","out/qualification/product/images/success.img",10000)?;
 for (feature,label,budget) in [("test-failure","failure",10000),("test-panic","panic",10000),("test-hang","hang",3000)] {
   build_kernel(feature,label)?;build_image(label)?;guest(label,&format!("out/qualification/product/images/{label}.img"),budget)?;
 }
 build_kernel("test-malformed-handoff","malformed")?;build_loader("test-malformed-handoff","malformed")?;build_image("malformed")?;
 guest("malformed","out/qualification/product/images/malformed.img",10000)?;
 guest("normal","out/qualification/product/images/normal.img",5000)?;
 validate_product_receipts()?;
 Ok(())
}
fn validate_product_receipts()->Result<(),String>{validate_product_receipts_mode("full")}
fn validate_product_receipts_mode(mode:&str)->Result<(),String>{
 fs::copy("tools/verify-product.sh","out/qualification/product/verify-product.sh").map_err(|e|e.to_string())?;
 let output=Command::new("python3").args(["tools/product-summary.py","out/qualification/product","--mode",mode]).status().map_err(|e|e.to_string())?;
 if output.success(){Ok(())}else{Err("product evidence summary rejected qualification results".into())}
}
