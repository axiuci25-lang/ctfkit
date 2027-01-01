//! ctfkit-core —— CTFkit 2.0 beta2 核心库
//!
//! 职责边界（与用户确认的架构一致）：
//! - workspace：临时工作区（关闭即清理）/持久化工作区 / 做题包 zip / writeup.md
//! - facts：事实黑板（键值 + 来源 + 时间 + 缺失提示）
//! - policy：授权目标白名单（首次授权入白名单、越界二次确认、扫描类默认限本机/私网）
//! - manifest：manifest v2（工具参数 + consumes/produces/next 契约）
//! - runner：调度 + Python sidecar 执行 + `--json` 解析 + flag 正则 + 产物登记
//! - solver：SQLi 一把梭状态机（探测 → orderby → union_probe → union_extract → flag）
//! - flags：flag 正则提取

pub mod ai;
pub mod archive;
pub mod envprobe;
pub mod facts;
pub mod flags;
pub mod manifest;
pub mod packages;
pub mod plan;
pub mod plan_directions;
pub mod plan_rev_pwn;
pub mod policy;
pub mod runner;
pub mod solver;
pub mod update;
pub mod workspace;

pub use archive::{ArchiveEntry, ArchiveFile, ArchiveRun, ArchiveStore, LegacyImportResult, LegacyPreview};
pub use envprobe::{EnvCategory, EnvItem, EnvReport, EnvSummary};
pub use update::{ReleaseInfo, UpdateAsset, UpdateCheck, UpdateDownload};
pub use ai::{AiChatMessage, AiChatRequest, AiChatResponse};
pub use facts::{Fact, FactStore};
pub use manifest::{ArgDef, Contract, ManifestV2, ProduceRule, ToolDef};
pub use packages::{PackageStatus, InstalledMeta};
pub use policy::{Policy, TargetDecision, WhitelistEntry};
pub use runner::{RunRecord, Runner, RunnerError};
pub use plan::{Plan, PlanBudget, PlanInput, PlanNode, ScoreDetail};
pub use solver::{BranchAction, BranchOption, DecisionPoint, Session, SqliOutcome};
pub use workspace::{Artifact, Workspace, WorkspaceKind};

pub const VERSION: &str = "2.1.0-beta4.1";