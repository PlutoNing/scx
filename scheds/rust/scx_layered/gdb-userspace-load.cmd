# scx_layered 用户态配置与 BPF load 前路径调试脚本。
# 从仓库根目录启动：
#   rust-gdb -q -x scheds/rust/scx_layered/gdb-userspace-load.cmd \
#     target/debug/scx_layered
#
# 默认参数只解析、展开并打印配置，不会 open/load/attach BPF。
# 第一轮完成后，在 GDB 中执行以下命令进入 BPF load 前路径：
#   set args --log-level debug f:scheds/rust/scx_layered/examples/avgruntime.json
#   run

set pagination off
set breakpoint pending on
set print pretty on
set print elements 200
set debuginfod enabled off

set args --log-level debug --print-and-exit f:scheds/rust/scx_layered/examples/avgruntime.json

# clap_main 属性宏会把源码中的 main(Opts) 重命名为 clap_main_fn。
break scx_layered::clap_main_fn

# 文件/内联 JSON 判断，以及 serde_json 反序列化。
break scx_layered::config::LayerSpec::parse

# argv 已转换成 Opts，开始遍历位置参数 specs。
break scheds/rust/scx_layered/src/main.rs:5380

# 模板展开入口。avgruntime.json 没有 template，此处用于观察 None 分支。
break scheds/rust/scx_layered/src/main.rs:5385

# 补 slice、weight、preempt 等运行时默认值。
break scheds/rust/scx_layered/src/main.rs:5424

# 计算是否需要内存带宽 PMU。
break scheds/rust/scx_layered/src/main.rs:5493

# 完整语义校验；--print-and-exit 模式不会走到这里。
break scx_layered::verify_layer_specs

# 用户态 Scheduler 初始化入口，以及拓扑/CpuPool 建立。
break scheds/rust/scx_layered/src/main.rs:2711
break scheds/rust/scx_layered/src/main.rs:2770

# 打开 BPF object；此时还没有 load。
break scheds/rust/scx_layered/src/main.rs:2881

# 开始填充 BPF rodata。
break scheds/rust/scx_layered/src/main.rs:2920

# 把 LayerSpec 转换到 BPF BSS layers[]。
break scx_layered::Scheduler::init_layers

# 最后一道安全断点：下一步 scx_ops_load! 会把程序和 maps load 进内核，
# 但还没有执行后面的 scx_ops_attach!。
break scheds/rust/scx_layered/src/main.rs:3051

echo \n已加载 scx_layered 配置/BPF-load 前断点。\n
echo 默认参数为 --print-and-exit；输入 run 开始安全的纯解析调试。\n
