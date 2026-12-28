// SPDX-License-Identifier: BSD-3-Clause
//! Stream one request to the authoritative host-lease scheduler.
use std::env;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let module = match env::var("VERIFIED_TOOLING_SCHEDULER_MODULE") {
        Ok(module)
            if module == "verified_tooling.host_lease.scheduler"
                || module == "host_lease.scheduler" =>
        {
            module
        }
        Err(env::VarError::NotPresent) => "verified_tooling.host_lease.scheduler".to_owned(),
        _ => {
            eprintln!("unsupported host-lease scheduler module");
            return ExitCode::from(2);
        }
    };
    let python = env::var_os("VERIFIED_TOOLING_PYTHON")
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| "python3".into());
    let mut command = Command::new(python);
    command.arg("-B").arg("-m").arg(module);

    // Replace this process on POSIX: signals, standard streams, and exit status
    // reach the scheduler directly without an intermediate lock owner.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = command.exec();
        eprintln!("could not launch host-lease scheduler: {error}");
        ExitCode::from(127)
    }
    #[cfg(not(unix))]
    {
        match command.status() {
            Ok(status) => ExitCode::from(
                status
                    .code()
                    .and_then(|code| u8::try_from(code).ok())
                    .unwrap_or(1),
            ),
            Err(error) => {
                eprintln!("could not launch host-lease scheduler: {error}");
                ExitCode::from(127)
            }
        }
    }
}
