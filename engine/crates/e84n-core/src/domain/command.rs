#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub display: String,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        let program = program.into();
        let mut parts = Vec::with_capacity(args.len() + 1);
        parts.push(program.clone());
        parts.extend(args.iter().cloned());
        Self {
            program,
            args,
            display: parts.join(" "),
        }
    }
}
