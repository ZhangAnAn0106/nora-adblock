import base64, pathlib, subprocess, os
# r199: lib.rs 已回滚 r149 并并入全部注入（液态 tab 例外），可直接重编。
root = pathlib.Path(__file__).parent
env = dict(os.environ, PATH=str(pathlib.Path.home()/"workspace/tools/cargo/bin")+":"+os.environ["PATH"],
           RUSTUP_HOME=str(pathlib.Path.home()/"workspace/tools/rustup"),
           CARGO_HOME=str(pathlib.Path.home()/"workspace/tools/cargo"))
subprocess.run(["cargo","build","--release","--target","wasm32-unknown-unknown"],cwd=root,env=env,check=True)
wasm = (root/"target/wasm32-unknown-unknown/release/nora_panel.wasm").read_bytes()
tpl = (root/"index.template.html").read_text()
out = tpl.replace("__WASM_B64__", base64.b64encode(wasm).decode())
dest = pathlib.Path.home()/"workspace/reviews/nora-adblock-fix55/webroot/index.html"
dest.write_text(out)
print(f"wasm={len(wasm)} html={len(out.encode())} -> {dest}")
