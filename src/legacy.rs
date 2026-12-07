use crate::output_file::{Destinations, StagedFile};
use crate::probe::{Finding, Verdict};
use crate::report::spreadsheet_text;
use crate::{Args, Format};
use anyhow::{Context, Result, ensure};
use rust_xlsxwriter::Workbook;
use std::{
    fs,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

const COLUMNS: [&str; 7] = [
    "username",
    "name",
    "url_main",
    "url_user",
    "exists",
    "http_status",
    "response_time_s",
];

#[derive(Default)]
pub(crate) struct Exports {
    text: Option<BufWriter<StagedFile>>,
    csv: Option<csv::Writer<StagedFile>>,
    xlsx: Option<(Workbook, StagedFile, u32)>,
}

fn report_name(username: &str, extension: &str) -> Result<PathBuf> {
    ensure!(
        !username.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*']),
        "username contains a character unsuitable for an output filename"
    );
    let stem = username
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    ensure!(
        !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !(stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.as_bytes().last().is_some_and(u8::is_ascii_digit)),
        "username is reserved as a filename"
    );
    Ok(PathBuf::from(format!("{username}.{extension}")))
}

pub(crate) struct OutputPlan {
    pub(crate) structured: Option<PathBuf>,
    pub(crate) per_user: Vec<ExportPaths>,
}

pub(crate) struct ExportPaths {
    text: Option<PathBuf>,
    csv: Option<PathBuf>,
    xlsx: Option<PathBuf>,
}

pub(crate) fn plan(args: &Args, usernames: &[String]) -> Result<OutputPlan> {
    let directory = args
        .folderoutput
        .as_deref()
        .unwrap_or_else(|| Path::new("."));
    if args.folderoutput.is_some() && (args.txt || args.csv) {
        fs::create_dir_all(directory)
            .with_context(|| format!("creating {}", directory.display()))?;
    }
    let mut destinations = Destinations::default();
    let structured = args
        .output
        .as_deref()
        .filter(|_| args.format != Format::Text)
        .map(|path| destinations.claim(path))
        .transpose()?;
    let text_output = args
        .output
        .as_deref()
        .filter(|_| args.format == Format::Text);
    let per_user = usernames
        .iter()
        .map(|username| {
            let text = if let Some(path) = text_output {
                Some(destinations.claim(path)?)
            } else if args.txt {
                Some(destinations.claim(&directory.join(report_name(username, "txt")?))?)
            } else {
                None
            };
            let csv = args
                .csv
                .then(|| destinations.claim(&directory.join(report_name(username, "csv")?)))
                .transpose()?;
            let xlsx = args
                .xlsx
                .then(|| destinations.claim(&report_name(username, "xlsx")?))
                .transpose()?;
            Ok::<_, anyhow::Error>(ExportPaths { text, csv, xlsx })
        })
        .collect::<Result<_>>()?;
    Ok(OutputPlan {
        structured,
        per_user,
    })
}

impl Exports {
    pub(crate) fn new(paths: ExportPaths) -> Result<Self> {
        let mut exports = Self::default();
        if let Some(path) = paths.text {
            exports.text = Some(BufWriter::new(StagedFile::new(path)?));
        }
        if let Some(path) = paths.csv {
            let mut writer = csv::Writer::from_writer(StagedFile::new(path)?);
            writer.write_record(COLUMNS)?;
            exports.csv = Some(writer);
        }
        if let Some(path) = paths.xlsx {
            let mut workbook = Workbook::new();
            let worksheet = workbook
                .add_worksheet_with_constant_memory()?
                .set_name("sheet1")?;
            worksheet.write_row(0, 0, COLUMNS)?;
            exports.xlsx = Some((workbook, StagedFile::new(path)?, 1));
        }
        Ok(exports)
    }

    pub(crate) fn record(&mut self, finding: &Finding<'_>, print_all: bool) -> Result<()> {
        let url = finding.url.as_ref().map_or("", url::Url::as_str);
        if finding.verdict == Verdict::Found
            && let Some(text) = &mut self.text
        {
            writeln!(text, "{url}")?;
        }
        if (self.csv.is_none() && self.xlsx.is_none())
            || (!print_all && finding.verdict != Verdict::Found)
        {
            return Ok(());
        }
        let verdict = match finding.verdict {
            Verdict::Found => "Claimed",
            Verdict::NotFound => "Available",
            Verdict::Inconclusive => "Unknown",
            Verdict::Skipped => "Illegal",
        };
        let status = finding.http_status.map(|value| value.to_string());
        let elapsed = finding.response_time_s.map(|value| value.to_string());
        let status_text = status.as_deref().unwrap_or_default();
        let elapsed_text = elapsed.as_deref().unwrap_or_default();
        let home = finding.home_url.as_deref().unwrap_or_default();
        if let Some(csv) = &mut self.csv {
            csv.write_record([
                spreadsheet_text(&finding.username).as_ref(),
                spreadsheet_text(&finding.site).as_ref(),
                spreadsheet_text(home).as_ref(),
                url,
                verdict,
                status_text,
                elapsed_text,
            ])?;
        }
        if let Some((workbook, _, row)) = &mut self.xlsx {
            let sheet = workbook.worksheet_from_index(0)?;
            sheet.write_string(*row, 0, finding.username.as_ref())?;
            sheet.write_string(*row, 1, finding.site.as_ref())?;
            for (column, value) in [(2, home), (3, url)] {
                if url::Url::parse(value).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
                {
                    sheet.write_url(*row, column, value)?;
                } else {
                    sheet.write_string(*row, column, value)?;
                }
            }
            sheet.write_string(*row, 4, verdict)?;
            if let Some(status) = finding.http_status {
                sheet.write_number(*row, 5, status)?;
            }
            if let Some(elapsed) = finding.response_time_s {
                sheet.write_number(*row, 6, elapsed)?;
            }
            *row += 1;
        }
        Ok(())
    }

    pub(crate) fn finish(self, found: usize) -> Result<()> {
        if let Some(mut text) = self.text {
            writeln!(text, "Total Websites Username Detected On : {found}")?;
            text.into_inner()
                .map_err(|error| error.into_error())?
                .commit()?;
        }
        if let Some(csv) = self.csv {
            csv.into_inner()
                .map_err(|error| error.into_error())?
                .commit()?;
        }
        if let Some((mut workbook, mut file, _)) = self.xlsx {
            workbook.save_to_writer(file.file())?;
            file.commit()?;
        }
        Ok(())
    }
}
