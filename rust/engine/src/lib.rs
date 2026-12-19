//! nora-adblock 判定引擎 (Rust 移植, 零外部依赖)。
//!
//! 来源: Go daemon list.go (黑白名单/通配/safety/$important/temp_allow/
//! DoH 表阶梯)、apprules.go (按应用规则/同步集)、dnsresp.go
//! (CNAME/SVCB 链判定)、ipverdict.go (ECH IP 兜底)、doh.go (CIDR 校验)、
//! main.go candidateJudge/judgeCandidates/echOuterBlocked。
//!
//! 设计: Engine 为不可变快照, 判定无锁、零分配 (归一快路借用、后缀
//! 切片查 HashSet<Box<str>>、通配段偏移引用); 热重载由守护层解析新
//! 快照后 Arc 交换。时间以 unix 秒传入, 热路径无时钟读。
//! 文件 IO / iptables / nfqueue / 学习落盘属守护层, 不在此 crate。

pub mod app;
pub mod domain;
pub mod engine;
pub mod hash;
pub mod ipverdict;
pub mod learnai;
pub mod lists;
pub mod wildcard;

pub use app::{AppAllowSync, AppRuleEntry, AppRuleMode, AppRules};
pub use domain::DomainSet;
pub use engine::{
    CandidateVerdict, CandidatesVerdict, ChainKind, ChainTarget, Counts, DnsRespVerdict,
    Engine, NameVerdict, Switches,
};
pub use ipverdict::IpVerdictCache;
pub use learnai::LearnAi;
pub use wildcard::WildcardSet;
