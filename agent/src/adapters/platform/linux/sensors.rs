//! Pressure stall information, temperature sensors, fans and power supplies (VEZHA-208 S1b):
//! `/proc/pressure/*`, `/sys/class/hwmon`, `/sys/class/power_supply`. All of it is absent on many
//! hosts (a container, a virtual machine, a kernel built without PSI); an absent file is silence.

use std::path::Path;

use super::text::{parse_f64, read_line};
use crate::ports::platform::{
    FanReading, PowerSupply, PressureLine, PressureReading, SensorReading,
};

/// `some avg10=0.00 avg60=0.00 avg300=0.00 total=0` and, for memory and I/O (and the CPU on a kernel
/// from 5.13), a `full` line of the same shape. Percentages outside 0 to 100 are clamped; a line that
/// lacks an average is not a reading. `None` when there is no `some` line.
pub(super) fn parse_pressure(resource: &str, text: &str) -> Option<PressureReading> {
    let mut some = None;
    let mut full = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(kind) = fields.next() else {
            continue;
        };
        let (mut avg10, mut avg60, mut avg300) = (None, None, None);
        for field in fields {
            let Some((k, v)) = field.split_once('=') else {
                continue;
            };
            let v = parse_f64(v).map(|v| v.clamp(0.0, 100.0));
            match k {
                "avg10" => avg10 = v,
                "avg60" => avg60 = v,
                "avg300" => avg300 = v,
                _ => {}
            }
        }
        let (Some(avg10), Some(avg60), Some(avg300)) = (avg10, avg60, avg300) else {
            continue;
        };
        let reading = PressureLine {
            avg10,
            avg60,
            avg300,
        };
        match kind {
            "some" => some = Some(reading),
            "full" => full = Some(reading),
            _ => {}
        }
    }
    Some(PressureReading {
        resource: resource.to_string(),
        some: some?,
        full,
    })
}

/// A temperature the sensors of real hardware can report: a chip that answers -273 or 255 degrees has
/// no sensor behind the file.
fn plausible_celsius(c: f64) -> bool {
    (-100.0..=300.0).contains(&c)
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

/// The series name of each chip. Two chips of one name (the two `coretemp` of a dual-socket board, two NVMe
/// drives, each `nvme` with a `Composite`) would send the same (chip, label) series twice in one sample
/// (S1b QA, F-2): chips that share a name are told apart by the device they sit on (the last component of
/// the `device` link: `coretemp.1`, `0000:01:00.0`), and, where that is missing or still shared, by their
/// `hwmonN` directory (not stable across boots, so the last resort). A chip with a name of its own keeps it.
fn chip_names(root: &Path, dirs: &[String], names: &[String]) -> Vec<String> {
    use std::collections::HashMap;
    let shared = |list: &[String]| {
        let mut count: HashMap<&str, usize> = HashMap::new();
        for n in list {
            *count.entry(n.as_str()).or_default() += 1;
        }
        list.iter()
            .map(|n| count[n.as_str()] > 1)
            .collect::<Vec<bool>>()
    };
    let device = |dir: &str| {
        std::fs::read_link(root.join(dir).join("device"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()))
            .filter(|s| !s.is_empty())
    };
    let mut out: Vec<String> = names.to_vec();
    for (i, again) in shared(names).into_iter().enumerate() {
        if again {
            if let Some(dev) = device(&dirs[i]) {
                out[i] = format!("{}-{dev}", names[i]);
            }
        }
    }
    for (i, again) in shared(&out.clone()).into_iter().enumerate() {
        if again {
            out[i] = format!("{}-{}", names[i], dirs[i]);
        }
    }
    out
}

/// The temperature and fan inputs of every `hwmon*` under `sys_class` (`/sys/class`), chips in name
/// order. `temp<N>_input` is in millidegrees Celsius and `fan<N>_input` in RPM; the label is the
/// `_label` file or `temp<N>` / `fan<N>`. A file that does not hold a number is skipped.
pub(super) fn read_hwmon(sys_class: &Path) -> (Vec<SensorReading>, Vec<FanReading>) {
    let mut temps = Vec::new();
    let mut fans = Vec::new();
    let root = sys_class.join("hwmon");
    let dirs: Vec<String> = entries(&root)
        .into_iter()
        .filter(|d| d.starts_with("hwmon"))
        .collect();
    let names: Vec<String> = dirs
        .iter()
        .map(|d| {
            read_line(&root.join(d).join("name"))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| d.clone())
        })
        .collect();
    let chips = chip_names(&root, &dirs, &names);
    for (dir_name, chip) in dirs.into_iter().zip(chips) {
        let dir = root.join(&dir_name);
        for file in entries(&dir) {
            let Some(stem) = file.strip_suffix("_input") else {
                continue;
            };
            // `temp1`, `fan2`: the name and then a number (a file `temp_input` is neither)
            let numbered = |prefix: &str| {
                stem.strip_prefix(prefix)
                    .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
            };
            let is_temp = numbered("temp");
            let is_fan = numbered("fan");
            if !is_temp && !is_fan {
                continue;
            }
            let Some(raw) = read_line(&dir.join(&file)).and_then(|s| s.parse::<f64>().ok()) else {
                continue;
            };
            let label = read_line(&dir.join(format!("{stem}_label")))
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| stem.to_string());
            if is_temp {
                let celsius = raw / 1000.0;
                if celsius.is_finite() && plausible_celsius(celsius) {
                    temps.push(SensorReading {
                        chip: chip.clone(),
                        label,
                        celsius,
                    });
                }
            } else if raw.is_finite() && raw >= 0.0 {
                fans.push(FanReading {
                    chip: chip.clone(),
                    label,
                    rpm: raw,
                });
            }
        }
    }
    (temps, fans)
}

/// The batteries and mains adapters under `sys_class/power_supply`: `type` is `Battery` or `Mains`
/// (the others, USB and the like, are left out), `capacity` a percent, `online` 0 or 1.
pub(super) fn read_power_supplies(sys_class: &Path) -> Vec<PowerSupply> {
    let root = sys_class.join("power_supply");
    let mut out = Vec::new();
    for name in entries(&root) {
        let dir = root.join(&name);
        let Some(kind) = read_line(&dir.join("type")) else {
            continue;
        };
        if kind != "Battery" && kind != "Mains" {
            continue;
        }
        let capacity_pct = read_line(&dir.join("capacity"))
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|c| c.is_finite() && (0.0..=100.0).contains(c));
        let online = read_line(&dir.join("online")).and_then(|s| match s.as_str() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        });
        out.push(PowerSupply {
            name,
            kind,
            capacity_pct,
            online,
        });
    }
    out
}
