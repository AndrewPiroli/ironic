use std::{ops::Deref, path::PathBuf};

use ironic_core::mem::*;
use clap::*;


#[derive(Parser, Debug, Clone)]
struct Args {
    file: PathBuf,
    #[command(subcommand)]
    verb: Verb,
    #[clap(long, default_value="./saved-writes")]
    writes_folder: PathBuf,
}

#[derive(Subcommand, Debug, Clone)]
#[command(rename_all = "lower")]
enum Verb {
    List,
    Flatten,
    WriteBack {
        destination: PathBuf
    },
}

fn main() {
    let args = Args::parse();
    let original_file = match BigEndianMemory::from_file(&args.file, WriteOption::None) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("Failed to open {}. Error {}", args.file.display(), err);
            std::process::exit(1);
        },
    };
    let hash = crc32fast::hash(original_file.data.deref());
    let pfs = match BigEndianMemory::get_patchfiles(hash, Some(args.writes_folder)) {
        Ok((_, pfs)) => pfs,
        Err(err) => {
            eprintln!("Could not locate PatchFiles for {} (hash {}). {err}", args.file.display(),hash);
            std::process::exit(2);
        },
    };
    match args.verb {
        Verb::List => {
            println!("Memory File: {}\nCRC32: {hash}\n# of MemoryPatchFiles: {}", args.file.display(), pfs.len());
        },
        Verb::Flatten => todo!(),
        Verb::WriteBack { destination } => todo!(),
    }
}