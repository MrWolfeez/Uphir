use std::{error::Error as StdError, fmt};

use aya::{
    include_bytes_aligned,
    maps::{MapData, MapError, RingBuf},
    programs::{ProgramError, TracePoint},
    BtfError, Ebpf, EbpfError,
};
use clap::ValueEnum;

const ENTER_PROGRAM: &str = "execve_probe";
const EXIT_PROGRAM: &str = "execve_exit";
const EVENTS_MAP: &str = "EVENTS";

/// Backend requested by the operator.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum Mode {
    /// Tente eBPF puis utilise /proc seulement en cas de limite environnementale.
    #[default]
    Auto,
    /// Exige eBPF et échoue si son initialisation n'est pas complète.
    Ebpf,
    /// Ignore l'initialisation eBPF et utilise directement /proc.
    #[value(name = "proc", alias = "proc-fs")]
    ProcFs,
}

impl fmt::Display for Mode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Auto => "auto",
            Self::Ebpf => "ebpf",
            Self::ProcFs => "proc",
        })
    }
}

/// Whether an initialization failure comes from the host or from Uphir itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitErrorCategory {
    Environment,
    Bug,
}

impl fmt::Display for InitErrorCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Environment => "Environment",
            Self::Bug => "Bug",
        })
    }
}

/// Exact stage reached by the eBPF initializer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitStage {
    LoadObject,
    FindEnterProgram,
    ConvertEnterProgram,
    LoadEnterProgram,
    AttachEnterTracepoint,
    FindExitProgram,
    ConvertExitProgram,
    LoadExitProgram,
    AttachExitTracepoint,
    FindEventsMap,
    OpenEventsRingBuf,
}

impl fmt::Display for InitStage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LoadObject => "chargement de l'objet eBPF embarqué",
            Self::FindEnterProgram => "recherche du programme execve_probe",
            Self::ConvertEnterProgram => "validation du type de execve_probe",
            Self::LoadEnterProgram => "chargement de execve_probe dans le noyau",
            Self::AttachEnterTracepoint => "attachement à sys_enter_execve",
            Self::FindExitProgram => "recherche du programme execve_exit",
            Self::ConvertExitProgram => "validation du type de execve_exit",
            Self::LoadExitProgram => "chargement de execve_exit dans le noyau",
            Self::AttachExitTracepoint => "attachement à sys_exit_execve",
            Self::FindEventsMap => "recherche de la map EVENTS",
            Self::OpenEventsRingBuf => "ouverture de la RingBuf EVENTS",
        })
    }
}

/// Contextual eBPF initialization failure used by the backend decision policy.
#[derive(Debug)]
pub struct InitError {
    stage: InitStage,
    category: InitErrorCategory,
    source: Box<dyn StdError + Send + Sync>,
}

impl InitError {
    fn new<E>(stage: InitStage, category: InitErrorCategory, source: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self {
            stage,
            category,
            source: Box::new(source),
        }
    }

    fn bug<E>(stage: InitStage, source: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::new(stage, InitErrorCategory::Bug, source)
    }

    pub fn stage(&self) -> InitStage {
        self.stage
    }

    pub fn category(&self) -> InitErrorCategory {
        self.category
    }

    pub fn detailed(&self) -> String {
        let mut message = self.to_string();
        let mut cause = StdError::source(self);
        while let Some(error) = cause {
            message.push_str(": ");
            message.push_str(&error.to_string());
            cause = error.source();
        }
        message
    }
}

impl fmt::Display for InitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} [{}]", self.stage, self.category)
    }
}

impl StdError for InitError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.source.as_ref())
    }
}

#[derive(Debug)]
struct MissingComponent(&'static str);

impl fmt::Display for MissingComponent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "composant eBPF embarqué absent : {}", self.0)
    }
}

impl StdError for MissingComponent {}

fn require_component<T>(
    component: Option<T>,
    stage: InitStage,
    name: &'static str,
) -> Result<T, InitError> {
    component.ok_or_else(|| InitError::bug(stage, MissingComponent(name)))
}

/// Fully initialized eBPF runtime. Dropping it closes the RingBuf and lets Aya
/// detach every link stored by the programs.
pub struct EbpfRuntime {
    pub events: RingBuf<MapData>,
    _bpf: Ebpf,
}

/// Initialize every eBPF component before the backend is declared operational.
pub fn init_ebpf() -> Result<EbpfRuntime, InitError> {
    let mut bpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/execve_probe_ebpf"
    )))
    .map_err(|error| {
        let category = classify_ebpf_error(&error);
        InitError::new(InitStage::LoadObject, category, error)
    })?;

    let enter_program = require_component(
        bpf.program_mut(ENTER_PROGRAM),
        InitStage::FindEnterProgram,
        ENTER_PROGRAM,
    )?;
    let enter_program: &mut TracePoint = enter_program
        .try_into()
        .map_err(|error| InitError::bug(InitStage::ConvertEnterProgram, error))?;
    enter_program.load().map_err(|error| {
        let category = classify_program_error(&error);
        InitError::new(InitStage::LoadEnterProgram, category, error)
    })?;
    enter_program
        .attach("syscalls", "sys_enter_execve")
        .map_err(|error| {
            let category = classify_program_error(&error);
            InitError::new(InitStage::AttachEnterTracepoint, category, error)
        })?;

    let exit_program = require_component(
        bpf.program_mut(EXIT_PROGRAM),
        InitStage::FindExitProgram,
        EXIT_PROGRAM,
    )?;
    let exit_program: &mut TracePoint = exit_program
        .try_into()
        .map_err(|error| InitError::bug(InitStage::ConvertExitProgram, error))?;
    exit_program.load().map_err(|error| {
        let category = classify_program_error(&error);
        InitError::new(InitStage::LoadExitProgram, category, error)
    })?;
    exit_program
        .attach("syscalls", "sys_exit_execve")
        .map_err(|error| {
            let category = classify_program_error(&error);
            InitError::new(InitStage::AttachExitTracepoint, category, error)
        })?;

    let events_map = require_component(
        bpf.take_map(EVENTS_MAP),
        InitStage::FindEventsMap,
        EVENTS_MAP,
    )?;
    let events: RingBuf<MapData> = RingBuf::try_from(events_map).map_err(|error| {
        let category = classify_map_error(&error);
        InitError::new(InitStage::OpenEventsRingBuf, category, error)
    })?;

    Ok(EbpfRuntime { events, _bpf: bpf })
}

fn classify_ebpf_error(error: &EbpfError) -> InitErrorCategory {
    match error {
        EbpfError::MapError(error) => classify_map_error(error),
        EbpfError::ProgramError(error) => classify_program_error(error),
        EbpfError::BtfError(error) => classify_btf_error(error),
        EbpfError::FileError { .. }
        | EbpfError::UnexpectedPinningType { .. }
        | EbpfError::ParseError(_)
        | EbpfError::RelocationError(_)
        | EbpfError::BtfRelocationError(_)
        | EbpfError::NoBTF => InitErrorCategory::Bug,
    }
}

fn classify_btf_error(error: &BtfError) -> InitErrorCategory {
    match error {
        BtfError::FileError { .. } | BtfError::LoadError { .. } => InitErrorCategory::Environment,
        _ => InitErrorCategory::Bug,
    }
}

fn classify_map_error(error: &MapError) -> InitErrorCategory {
    match error {
        MapError::CreateError { .. }
        | MapError::IoError(_)
        | MapError::SyscallError(_)
        | MapError::PinError { .. }
        | MapError::ProgIdNotSupported => InitErrorCategory::Environment,
        _ => InitErrorCategory::Bug,
    }
}

fn classify_program_error(error: &ProgramError) -> InitErrorCategory {
    match error {
        ProgramError::LoadError { .. }
        | ProgramError::SyscallError(_)
        | ProgramError::TracePointError(_)
        | ProgramError::IOError(_) => InitErrorCategory::Environment,
        ProgramError::MapError(error) => classify_map_error(error),
        ProgramError::Btf(error) => classify_btf_error(error),
        _ => InitErrorCategory::Bug,
    }
}

/// Result of the optional initialization attempt passed to the pure policy.
#[derive(Debug)]
pub enum InitAttempt<T> {
    Skipped,
    Ready(T),
    Failed(InitError),
}

/// Backend selected by [`decide`].
#[derive(Debug)]
pub enum Backend<T> {
    Ebpf(T),
    ProcFs { fallback_reason: Option<InitError> },
}

/// Fatal backend-selection error.
#[derive(Debug)]
pub enum FatalError {
    EbpfRequired(InitError),
    Internal(InitError),
    InvalidDecisionState { mode: Mode },
}

impl FatalError {
    pub fn init_error(&self) -> Option<&InitError> {
        match self {
            Self::EbpfRequired(error) | Self::Internal(error) => Some(error),
            Self::InvalidDecisionState { .. } => None,
        }
    }
}

impl fmt::Display for FatalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EbpfRequired(_) => formatter.write_str(
                "le mode eBPF est obligatoire, mais son initialisation a échoué",
            ),
            Self::Internal(_) => formatter.write_str(
                "l'initialisation eBPF révèle une erreur interne qui ne doit pas être masquée par le fallback",
            ),
            Self::InvalidDecisionState { mode } => write!(
                formatter,
                "état interne invalide lors de la sélection du backend en mode {mode}"
            ),
        }
    }
}

impl StdError for FatalError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.init_error()
            .map(|error| error as &(dyn StdError + 'static))
    }
}

/// Apply the backend policy without touching the host or the kernel.
pub fn decide<T>(mode: Mode, attempt: InitAttempt<T>) -> Result<Backend<T>, FatalError> {
    match (mode, attempt) {
        (Mode::Auto, InitAttempt::Ready(runtime)) | (Mode::Ebpf, InitAttempt::Ready(runtime)) => {
            Ok(Backend::Ebpf(runtime))
        }
        (Mode::Auto, InitAttempt::Failed(error))
            if error.category() == InitErrorCategory::Environment =>
        {
            Ok(Backend::ProcFs {
                fallback_reason: Some(error),
            })
        }
        (Mode::Auto, InitAttempt::Failed(error)) => Err(FatalError::Internal(error)),
        (Mode::Ebpf, InitAttempt::Failed(error)) => Err(FatalError::EbpfRequired(error)),
        (Mode::ProcFs, InitAttempt::Skipped) => Ok(Backend::ProcFs {
            fallback_reason: None,
        }),
        (mode, _) => Err(FatalError::InvalidDecisionState { mode }),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use aya::programs::TracePointError;

    use super::*;

    fn test_error(category: InitErrorCategory) -> InitError {
        InitError::new(
            InitStage::LoadObject,
            category,
            io::Error::other("test initialization failure"),
        )
    }

    #[test]
    fn auto_uses_ready_ebpf_runtime() {
        assert!(matches!(
            decide(Mode::Auto, InitAttempt::Ready(42)),
            Ok(Backend::Ebpf(42))
        ));
    }

    #[test]
    fn auto_falls_back_only_for_environment_errors() {
        let backend = decide::<()>(
            Mode::Auto,
            InitAttempt::Failed(test_error(InitErrorCategory::Environment)),
        )
        .expect("environment failure should select /proc");

        assert!(matches!(
            backend,
            Backend::ProcFs {
                fallback_reason: Some(_)
            }
        ));
    }

    #[test]
    fn auto_rejects_bug_errors() {
        assert!(matches!(
            decide::<()>(
                Mode::Auto,
                InitAttempt::Failed(test_error(InitErrorCategory::Bug))
            ),
            Err(FatalError::Internal(_))
        ));
    }

    #[test]
    fn explicit_ebpf_uses_ready_runtime() {
        assert!(matches!(
            decide(Mode::Ebpf, InitAttempt::Ready(42)),
            Ok(Backend::Ebpf(42))
        ));
    }

    #[test]
    fn explicit_ebpf_rejects_every_initialization_error() {
        for category in [InitErrorCategory::Environment, InitErrorCategory::Bug] {
            assert!(matches!(
                decide::<()>(Mode::Ebpf, InitAttempt::Failed(test_error(category))),
                Err(FatalError::EbpfRequired(_))
            ));
        }
    }

    #[test]
    fn explicit_proc_skips_ebpf() {
        assert!(matches!(
            decide::<()>(Mode::ProcFs, InitAttempt::Skipped),
            Ok(Backend::ProcFs {
                fallback_reason: None
            })
        ));
    }

    #[test]
    fn inconsistent_attempt_states_are_fatal() {
        assert!(matches!(
            decide::<()>(Mode::Auto, InitAttempt::Skipped),
            Err(FatalError::InvalidDecisionState { mode: Mode::Auto })
        ));
        assert!(matches!(
            decide::<()>(Mode::Ebpf, InitAttempt::Skipped),
            Err(FatalError::InvalidDecisionState { mode: Mode::Ebpf })
        ));
        assert!(matches!(
            decide(Mode::ProcFs, InitAttempt::Ready(())),
            Err(FatalError::InvalidDecisionState { mode: Mode::ProcFs })
        ));
    }

    #[test]
    fn missing_program_and_map_are_classified_as_bugs() {
        for (stage, name) in [
            (InitStage::FindEnterProgram, ENTER_PROGRAM),
            (InitStage::FindExitProgram, EXIT_PROGRAM),
            (InitStage::FindEventsMap, EVENTS_MAP),
        ] {
            let error = require_component::<()>(None, stage, name)
                .expect_err("a missing embedded component must fail");
            assert_eq!(error.stage(), stage);
            assert_eq!(error.category(), InitErrorCategory::Bug);
            assert!(error.to_string().contains(name));
        }
    }

    #[test]
    fn missing_tracepoint_is_classified_as_an_environment_error() {
        let error = ProgramError::TracePointError(TracePointError::FileError {
            filename: "syscalls/sys_enter_execve".to_string(),
            io_error: io::Error::new(io::ErrorKind::NotFound, "tracepoint absent"),
        });

        assert_eq!(
            classify_program_error(&error),
            InitErrorCategory::Environment
        );
    }

    #[test]
    fn invalid_program_and_map_types_are_classified_as_bugs() {
        assert_eq!(
            classify_program_error(&ProgramError::UnexpectedProgramType),
            InitErrorCategory::Bug
        );
        assert_eq!(
            classify_map_error(&MapError::InvalidMapType { map_type: 1 }),
            InitErrorCategory::Bug
        );
    }
}
