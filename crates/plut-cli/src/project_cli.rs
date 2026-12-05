//! Project status lines for `--verbose` and `--print-context`.

use plut_core::{Project, Target};

/// Print the model, contexts, generated count, rule count and targets.
pub(crate) fn print_model(project: &Project, targets: &[Target]) {
    let counts = project.context_counts();
    println!("model: {}", project.model.describe());
    println!(
        "contexts: server {}, client {}, shared {}, unknown {}",
        counts[0], counts[1], counts[2], counts[3]
    );
    println!(
        "targets: {}",
        targets
            .iter()
            .map(|target| target.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    if project.generated > 0 {
        println!("generated: {} files not analyzed", project.generated);
    }
    println!(
        "rules: {} (engine {}), taint {}",
        plut_rules::registry().len(),
        env!("CARGO_PKG_VERSION"),
        plut_taint::VERSION
    );
}

/// Print each file's run context.
pub(crate) fn print_context(project: &Project) {
    let width = project
        .files
        .iter()
        .map(|file| file.relative.to_string_lossy().chars().count())
        .max()
        .unwrap_or(0);

    for file in &project.files {
        let relative = file.relative.to_string_lossy();
        let instance = if file.instance_path.is_empty() {
            "-"
        } else {
            file.instance_path.as_str()
        };
        println!(
            "{:<7} {relative:<width$}  {instance}",
            file.run_context.as_str(),
            width = width
        );
    }
}
