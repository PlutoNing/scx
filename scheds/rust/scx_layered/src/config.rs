// Copyright (c) Meta Platforms, Inc. and affiliates.

// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.
use std::fs;
use std::io::Read;

use anyhow::Result;
use serde::Deserialize;
use serde::Serialize;

use crate::bpf_intf;
use crate::LayerGrowthAlgo;

use scx_utils::Cpumask;

/* #[serde(transparent)] 意味着 JSON 是：
[
  {
    "name": "latency",
    "matches": [[{"NiceBelow": 0}]],
    "kind": {
      "Open": {
        "slice_us": 1000
      }
    }
  },
  {
    "name": "default",
    "matches": [[]],
    "kind": {
      "Grouped": {
        "util_range": [0.4, 0.8]
      }
    }
  }
]
 */
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LayerConfig {
    pub specs: Vec<LayerSpec>,
}
/*
 整个文件              → LayerConfig
每个层对象            → LayerSpec
matches 外层数组      → Vec<Vec<LayerMatch>>
matches 内层数组      → Vec<LayerMatch>
{"AvgRuntime":[a,b]}  → LayerMatch::AvgRuntime(a, b)
kind.Confined         → LayerKind::Confined
kind.Grouped          → LayerKind::Grouped
placement             → LayerPlacement
======================================================
 */
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LayerSpec {
    /*层名，最终写入 BPF layer.name。  */
    pub name: String,
    /* cpuset：不是用户 JSON 字段，由 template 展开时内部生成。 */
    #[serde(skip)]
    pub cpuset: Option<Cpumask>,
    pub comment: Option<String>,
    /* template：启动时根据 cgroup 展开多个 layer。 */
    pub template: Option<LayerMatch>,
    /* matches：任务归层规则。 */
    pub matches: Vec<Vec<LayerMatch>>,
    /* kind：Confined、Grouped、Open。 */
    pub kind: LayerKind,
}

impl LayerSpec {
    /* 可以传多个配置参数：scx_layered f:/etc/scx/base.json f:/etc/scx/extra.json
    多个输入不是覆盖，而是按照参数顺序追加到同一个 LayerConfig.specs。 */
    pub fn parse(input: &str) -> Result<Vec<Self>> {
        /* 文件配置必须有 f: 或 file: 前缀 */
        let config: LayerConfig = if input.starts_with("f:") || input.starts_with("file:") {
            let mut f = fs::OpenOptions::new()
                .read(true)
                .open(input.split_once(':').unwrap().1)?;
            let mut content = String::new();
            f.read_to_string(&mut content)?;
            serde_json::from_str(&content)?
        } else {
            serde_json::from_str(input)?
        };
        /* 这里是直接从json反序列化为json对象吗，还是说这个类实现了from str接口，在哪？ */
        Ok(config.specs)
    }

    pub fn nodes(&self) -> &Vec<usize> {
        &self.kind.common().nodes
    }

    pub fn llcs(&self) -> &Vec<usize> {
        &self.kind.common().llcs
    }

    pub fn nodes_mut(&mut self) -> &mut Vec<usize> {
        &mut self.kind.common_mut().nodes
    }

    pub fn llcs_mut(&mut self) -> &mut Vec<usize> {
        &mut self.kind.common_mut().llcs
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub enum LayerPlacement {
    #[default]
    Standard,
    Sticky,
    Floating,
}

/* matches 的识别方式
类型是：Vec<Vec<LayerMatch>>
语义：
外层 Vec：OR
内层 Vec：AND
配置数组顺序：匹配优先级
例如："matches": [
  [
    {"CgroupPrefix": "system.slice/"},
    {"NiceBelow": 0}
  ],
  [
    {"CommPrefix": "critical"}
  ]
]
表示：(cgroup 前缀匹配 AND nice < 0)
OR
(comm 前缀匹配 critical)
任务会按照 layer 数组顺序，从 layer 0 开始匹配，进入第一个成功的 layer。
 */
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LayerMatch {
    /*  支持的匹配类型
主要分为cgroup：CgroupPrefix、CgroupSuffix、CgroupContains、CgroupRegex */
    CgroupPrefix(String),
    CgroupSuffix(String),
    CgroupContains(String),
    CgroupRegex(String),
    /* 任务名：CommPrefix、PcommPrefix 及 Exclude 版本 */
    CommPrefix(String),
    CommPrefixExclude(String),
    PcommPrefix(String),
    PcommPrefixExclude(String),
    /* nice：NiceAbove、NiceBelow、NiceEquals */
    NiceAbove(i32),
    NiceBelow(i32),
    NiceEquals(i32),
    /* 身份：UID、GID、PID、PPID、TGID、PID namespace */
    UIDEquals(u32),
    GIDEquals(u32),
    PIDEquals(u32),
    PPIDEquals(u32),
    TGIDEquals(u32),
    NSPIDEquals(u64, u32),
    NSEquals(u32),
    CmdJoin(String),
    /* 任务属性：IsGroupLeader、IsKthread */
    IsGroupLeader(bool),
    IsKthread(bool),
    /* GPU：UsedGpuTid、UsedGpuPid */
    UsedGpuTid(bool),
    UsedGpuPid(bool),
/* 运行特征：AvgRuntime */
    AvgRuntime(u64, u64),
    /* 用户 hint：HintEquals */
    HintEquals(u64),
    /* 动态状态：SystemCpuUtilBelow、DsqInsertBelow */
    SystemCpuUtilBelow(f64),
    DsqInsertBelow(f64),
    /* UMA affinity：NumaNode */
    NumaNode(u32),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LayerCommon {
    #[serde(default)]
    pub min_exec_us: u64,
    #[serde(default)]
    pub yield_ignore: f64,
    #[serde(default)]
    pub slice_us: u64,
    #[serde(default)]
    pub fifo: bool,
    #[serde(default)]
    pub preempt: bool,
    #[serde(default)]
    pub preempt_first: bool,
    #[serde(default)]
    pub exclusive: bool,
    #[serde(default, skip_serializing)]
    pub allow_node_aligned: Option<bool>,
    #[serde(default)]
    pub skip_remote_node: bool,
    #[serde(default)]
    pub prev_over_idle_core: bool,
    #[serde(default)]
    pub weight: u32,
    #[serde(default)]
    pub disallow_open_after_us: Option<u64>,
    #[serde(default)]
    pub disallow_preempt_after_us: Option<u64>,
    #[serde(default)]
    pub xllc_mig_min_us: f64,
    #[serde(default, skip_serializing)]
    pub idle_smt: Option<bool>,
    #[serde(default)]
    pub growth_algo: LayerGrowthAlgo,
    /// Half-life in milliseconds for holding recent utilization peaks when
    /// deciding whether a layer should shrink. 0 disables peak holding.
    #[serde(default)]
    pub util_peak_half_life_ms: u64,
    #[serde(default)]
    pub perf: u64,
    #[serde(default)]
    pub idle_resume_us: Option<u32>,
    #[serde(default)]
    pub nodes: Vec<usize>,
    #[serde(default)]
    pub llcs: Vec<usize>,
    #[serde(default)]
    pub placement: LayerPlacement,
    #[serde(default)]
    pub member_expire_ms: u64,
    #[serde(default = "default_xnuma_threshold")]
    pub xnuma_threshold: (f64, f64),
    #[serde(default = "default_xnuma_threshold_delta")]
    pub xnuma_threshold_delta: (f64, f64),
}

fn default_xnuma_threshold() -> (f64, f64) {
    (0.6, 0.7)
}

fn default_xnuma_threshold_delta() -> (f64, f64) {
    (0.2, 0.3)
}

/* */
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LayerKind {
    /* 
  Confined
用户态给它分配一组 CPU，任务原则上只能在本层 CPU 上运行。
有 util_range，所以用户态会根据利用率扩缩 CPU。
可以用 cpus_range 限制 CPU 数上下界。
适合需要较强局部性和资源限制的任务。
“原则上”而非绝对，是因为还存在：

affinity 冲突；
fallback/rescue；
调度器异常恢复路径。  
     */
    Confined {
        util_range: (f64, f64),
        #[serde(default)]
        cpus_range: Option<(usize, usize)>,

        #[serde(default)]
        cpus_range_frac: Option<(f64, f64)>,

        #[serde(default)]
        membw_gb: Option<f64>,

        #[serde(default)]
        protected: bool,

        #[serde(flatten)]
        common: LayerCommon,
    },
/* Grouped
同样拥有自己的 CPU 集合。
正常情况下优先本层 CPU。
本层繁忙时，可以借用其他未保护的空闲 CPU。
比 Confined 更 work-conserving。
idle_confined=true 时，未饱和前表现得更像 Confined。 */
    Grouped {
        util_range: (f64, f64),
        #[serde(default)]
        util_includes_open_cputime: bool,
        #[serde(default)]
        cpus_range: Option<(usize, usize)>,

        #[serde(default)]
        cpus_range_frac: Option<(f64, f64)>,

        #[serde(default)]
        membw_gb: Option<f64>,

        #[serde(default)]
        protected: bool,

        /// When true, idle CPU selection only considers the layer's own
        /// CPUs until the layer becomes saturated (i.e., no idle CPU is
        /// found and check_no_idle is set) or the system is fully
        /// allocated (all CPUs assigned to layers). At that point, idle
        /// search falls back to unprotected CPUs like a normal Grouped
        /// layer. Provides Confined-style cache locality under normal
        /// load with Grouped-style overflow under pressure.
        #[serde(default)]
        idle_confined: bool,

        #[serde(flatten)]
        common: LayerCommon,
    },
/* Open
不要求独占自己的固定 CPU。
用户态把 Confined/Grouped 没有使用的剩余 CPU 给 Open 层。
如果剩余 CPU 不够，也可以在允许条件下使用其他 CPU。
不参与 calc_target_nr_cpus() 的普通动态 target 计算。
所以 Open 可以理解为接收 Confined/Grouped 没占用的资源。 */
    Open {
        #[serde(flatten)]
        common: LayerCommon,
    },
}

impl LayerKind {
    /* 三者映射到 */
    pub fn as_bpf_enum(&self) -> i32 {
        match self {
            LayerKind::Confined { .. } => bpf_intf::layer_kind_LAYER_KIND_CONFINED as i32,
            LayerKind::Grouped { .. } => bpf_intf::layer_kind_LAYER_KIND_GROUPED as i32,
            LayerKind::Open { .. } => bpf_intf::layer_kind_LAYER_KIND_OPEN as i32,
        }
    }

    pub fn common(&self) -> &LayerCommon {
        match self {
            LayerKind::Confined { common, .. }
            | LayerKind::Grouped { common, .. }
            | LayerKind::Open { common, .. } => common,
        }
    }

    pub fn common_mut(&mut self) -> &mut LayerCommon {
        match self {
            LayerKind::Confined { common, .. }
            | LayerKind::Grouped { common, .. }
            | LayerKind::Open { common, .. } => common,
        }
    }

    pub fn util_range(&self) -> Option<(f64, f64)> {
        match self {
            LayerKind::Confined { util_range, .. } | LayerKind::Grouped { util_range, .. } => {
                Some(*util_range)
            }
            _ => None,
        }
    }

    pub fn util_includes_open_cputime(&self) -> bool {
        match self {
            LayerKind::Grouped {
                util_includes_open_cputime,
                ..
            } => *util_includes_open_cputime,
            _ => false,
        }
    }
}
