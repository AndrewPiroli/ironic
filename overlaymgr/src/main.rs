use std::{ops::{Deref, DerefMut}, path::PathBuf};

use clap::*;
use ironic_core::mem::*;
use iset::IntervalMap;

#[derive(Parser, Debug, Clone)]
struct Args {
    file: PathBuf,
    #[command(subcommand)]
    verb: Verb,
    #[clap(long, default_value = "./saved-writes")]
    writes_folder: PathBuf,
}

#[derive(Subcommand, Debug, Clone)]
#[command(rename_all = "lower")]
enum Verb {
    List,
    Flatten,
    WriteBack { destination: PathBuf },
}

fn main() {
    let args = Args::parse();
    let original_file = match BigEndianMemory::from_file(&args.file, WriteOption::None) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("Failed to open {}. Error {}", args.file.display(), err);
            std::process::exit(1);
        }
    };
    let hash = crc32fast::hash(original_file.data.deref());
    let pfs = match BigEndianMemory::get_patchfiles(hash, Some(args.writes_folder.clone())) {
        Ok((_, pfs)) => pfs,
        Err(err) => {
            eprintln!(
                "Could not locate PatchFiles for {} (hash {}). {err}",
                args.file.display(),
                hash
            );
            std::process::exit(2);
        }
    };
    match args.verb {
        Verb::List => {
            println!(
                "Memory File: {}\nCRC32: {hash}\n# of MemoryPatchFiles: {}",
                args.file.display(),
                pfs.len()
            );
        }
        Verb::Flatten => {
            let new_mps = flatten(&pfs);
            let mut new_mpf = MemoryPatchFile::new_raw(hash, new_mps);
            let old_dir =
                PathBuf::from(format!("{}/{hash}/", args.writes_folder.to_string_lossy()));
            let bup_dir = PathBuf::from(format!(
                "{}/{hash}-old/",
                args.writes_folder.to_string_lossy()
            ));
            copytree(old_dir.clone(), bup_dir.clone()).unwrap();
            std::fs::remove_dir_all(old_dir.clone()).unwrap();
            std::fs::create_dir(old_dir.clone()).unwrap();
            new_mpf.merge_adjacent_ranges();
            new_mpf
                .to_file(format!("{}/1", old_dir.to_string_lossy()).into())
                .unwrap();
            std::fs::remove_dir_all(bup_dir).unwrap();
        }
        Verb::WriteBack { destination } => {
            let original_mem = original_file.data.deref();
            let mut new_mem = original_mem.to_owned();
            pfs.iter().for_each(|pf| patch(pf, new_mem.deref_mut()));
            if std::fs::exists(&destination).unwrap() {
                eprintln!("Destination exists");
                std::process::exit(3);
            }
            std::fs::write(destination, new_mem).unwrap();
        }
    }
}

fn patch(mpf: &MemoryPatchFile, target: &mut [u8]) {
    for patches in &mpf.ranges {
        target[patches.offset..(patches.offset + patches.data.len())]
            .copy_from_slice(&patches.data);
    }
}

fn flatten(pfs: &[MemoryPatchFile]) -> Vec<MemoryPatch> {
    let mut writes: IntervalMap<usize, Vec<u8>> = IntervalMap::new();

    for patch in pfs.iter().flat_map(|pf| &pf.ranges) {
        let off = patch.offset;
        let write_range = off..off + patch.data.len();
        let overlapping: Vec<_> = writes.intervals(write_range.clone()).collect();

        let mut new_range = write_range.clone();
        for range in &overlapping {
            new_range.start = new_range.start.min(range.start);
            new_range.end = new_range.end.max(range.end);
        }

        let mut merged_data = vec![0; new_range.len()];
        for range in overlapping {
            let existing_data = writes.remove(range.clone()).unwrap();
            let inner_offset = range.start - new_range.start;
            merged_data[inner_offset..inner_offset + existing_data.len()]
                .copy_from_slice(&existing_data);
        }

        let inner_offset = off - new_range.start;
        merged_data[inner_offset..inner_offset + patch.data.len()].copy_from_slice(&patch.data);
        writes.insert(new_range, merged_data);
    }

    writes
        .iter(..)
        .map(|(range, data)| MemoryPatch {
            offset: range.start,
            data: data.clone(),
        })
        .collect()
}

fn copytree(src: PathBuf, dst: PathBuf) -> std::io::Result<()> {
    use std::fs::*;
    create_dir_all(&dst)?;
    for entry in read_dir(&src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_file() {
            let name = entry.file_name();
            let f_src = format!("{}/{}", src.to_string_lossy(), name.to_string_lossy());
            let f_dst = format!("{}/{}", dst.to_string_lossy(), name.to_string_lossy());
            copy(f_src, f_dst)?;
        }
    }
    Ok(())
}
