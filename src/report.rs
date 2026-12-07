use crate::probe::{Finding, Verdict};
use anyhow::{Context, Result};
use std::borrow::Cow;
use std::io::{self, BufWriter, Write};

type Destination<'a> = Box<dyn Write + 'a>;

const DISCORD_USERNAME_CHECK: &str =
    "https://discord.com/api/v9/unique-username/username-attempt-unauthed";

pub(crate) struct Report<'a>(Output<'a>);

enum Output<'a> {
    Text {
        writer: BufWriter<Destination<'a>>,
        color: bool,
        verbose: bool,
    },
    Pipe(BufWriter<Destination<'a>>),
    Json {
        writer: BufWriter<Destination<'a>>,
        first: bool,
    },
    Csv(Box<csv::Writer<Destination<'a>>>),
}

impl<'a> Report<'a> {
    pub(crate) fn text(output: Destination<'a>, color: bool, verbose: bool) -> Self {
        Self(Output::Text {
            writer: BufWriter::new(output),
            color,
            verbose,
        })
    }

    pub(crate) fn pipe(output: Destination<'a>) -> Self {
        Self(Output::Pipe(BufWriter::new(output)))
    }

    pub(crate) fn json(output: Destination<'a>) -> Result<Self> {
        let mut writer = BufWriter::new(output);
        write!(writer, "[")?;
        Ok(Self(Output::Json {
            writer,
            first: true,
        }))
    }

    pub(crate) fn csv(output: Destination<'a>) -> Result<Self> {
        let mut writer = csv::WriterBuilder::new()
            .has_headers(false)
            .from_writer(output);
        writer.write_record([
            "username",
            "site",
            "url",
            "verdict",
            "http_status",
            "detail",
            "upstream_excluded",
            "nsfw",
        ])?;
        Ok(Self(Output::Csv(Box::new(writer))))
    }

    pub(crate) fn record(&mut self, finding: &Finding<'_>) -> Result<()> {
        match &mut self.0 {
            Output::Pipe(writer) => {
                let url = finding.url.as_ref().context("missing profile URL")?;
                writeln!(writer, "{url}")?;
                writer.flush()?;
            }
            Output::Text {
                writer,
                color,
                verbose,
            } => {
                let url = finding.url.as_ref().map_or("", url::Url::as_str);
                let found = finding.verdict == Verdict::Found;
                let sign = if found { '+' } else { '-' };
                if *color {
                    let code = if found { "32" } else { "31" };
                    write!(writer, "[\x1b[{code}m{sign}\x1b[0m]")?;
                } else {
                    write!(writer, "[{sign}]")?;
                }
                if *verbose && let Some(elapsed) = finding.response_time_s {
                    write!(writer, " [{:.0}ms]", elapsed * 1000.0)?;
                }
                let message = match finding.verdict {
                    Verdict::Found if url == DISCORD_USERNAME_CHECK => "username taken",
                    Verdict::Found => url,
                    Verdict::NotFound => "Not Found!",
                    Verdict::Skipped => finding
                        .detail
                        .as_deref()
                        .unwrap_or("Illegal Username Format For This Site!"),
                    Verdict::Inconclusive => finding.detail.as_deref().unwrap_or("Inconclusive"),
                };
                write!(writer, " {}: {message}", finding.site)?;
                if *verbose && let Some(status) = finding.http_status {
                    write!(writer, " [HTTP {status}]")?;
                }
                if finding.upstream_excluded {
                    write!(writer, " [Warning: this rule may return false matches]")?;
                }
                if finding.nsfw {
                    write!(writer, "\tNSFW")?;
                }
                writeln!(writer)?;
            }
            Output::Json { writer, first } => {
                if !*first {
                    write!(writer, ",")?;
                }
                writeln!(writer)?;
                serde_json::to_writer(writer, finding)?;
                *first = false;
            }
            Output::Csv(writer) => {
                let username = spreadsheet_text(&finding.username);
                let site = spreadsheet_text(&finding.site);
                let status = finding.http_status.map(|status| status.to_string());
                writer.write_record([
                    username.as_ref(),
                    site.as_ref(),
                    finding.url.as_ref().map_or("", url::Url::as_str),
                    finding.verdict.label(),
                    status.as_deref().unwrap_or_default(),
                    finding.detail.as_deref().unwrap_or_default(),
                    if finding.upstream_excluded {
                        "true"
                    } else {
                        "false"
                    },
                    if finding.nsfw { "true" } else { "false" },
                ])?;
            }
        }
        Ok(())
    }

    pub(crate) fn flush_text(&mut self) -> Result<()> {
        if let Output::Text { writer, .. } = &mut self.0 {
            writer.flush()?;
        }
        Ok(())
    }

    pub(crate) fn text_notice(&mut self, notice: std::fmt::Arguments<'_>) -> Result<()> {
        if let Output::Text { writer, .. } = &mut self.0 {
            writeln!(writer, "{notice}")?;
        }
        Ok(())
    }

    pub(crate) fn dump(&mut self, finding: &Finding<'_>) -> Result<()> {
        let Some(dump) = &finding.dump else {
            return Ok(());
        };
        let mut stderr;
        let writer: &mut dyn Write = match &mut self.0 {
            Output::Pipe(_) => return Ok(()),
            Output::Text { writer, .. } => writer,
            Output::Json { .. } | Output::Csv(_) => {
                stderr = io::stderr().lock();
                &mut stderr
            }
        };
        writeln!(
            writer,
            ">>> {} / {} (HTTP {:?})",
            finding.site, finding.username, finding.http_status
        )?;
        let body = String::from_utf8_lossy(&dump.bytes);
        for part in body.split_inclusive(|character: char| {
            character.is_control() && !matches!(character, '\n' | '\r' | '\t')
        }) {
            if let Some(last) = part.chars().last()
                && last.is_control()
                && !matches!(last, '\n' | '\r' | '\t')
                && let Some(prefix) = part.strip_suffix(last)
            {
                write!(writer, "{prefix}{}", last.escape_default())?;
            } else {
                write!(writer, "{part}")?;
            }
        }
        writeln!(writer)?;
        if dump.truncated {
            writeln!(writer, "[response truncated at 2 MiB]")?;
        }
        writeln!(writer, "<<<")?;
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<()> {
        match self.0 {
            Output::Text { mut writer, .. } | Output::Pipe(mut writer) => writer.flush()?,
            Output::Json { mut writer, first } => {
                if !first {
                    writeln!(writer)?;
                }
                writeln!(writer, "]")?;
                writer.flush()?;
            }
            Output::Csv(mut writer) => writer.flush()?,
        }
        Ok(())
    }
}

pub(crate) fn spreadsheet_text(text: &str) -> Cow<'_, str> {
    if text
        .trim_start()
        .starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
    {
        Cow::Owned(format!("'{text}"))
    } else {
        Cow::Borrowed(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> Finding<'static> {
        Finding {
            username: "alice".into(),
            site: "Example".into(),
            source: None,
            home_url: None,
            url: Some(url::Url::parse("https://example.test/alice").unwrap()),
            verdict: Verdict::Found,
            http_status: Some(200),
            detail: None,
            response_time_s: None,
            dump: None,
            upstream_excluded: false,
            nsfw: false,
        }
    }

    #[test]
    fn text_explains_discord_and_warns_about_flagged_rules() {
        let discord = Finding {
            site: "Discord (User)".into(),
            url: Some(url::Url::parse(DISCORD_USERNAME_CHECK).unwrap()),
            ..finding()
        };
        let flagged = Finding {
            upstream_excluded: true,
            ..finding()
        };
        let mut output = Vec::new();
        let mut report = Report::text(Box::new(&mut output), false, false);
        report.record(&discord).unwrap();
        report.record(&flagged).unwrap();
        report.finish().unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            concat!(
                "[+] Discord (User): username taken\n",
                "[+] Example: https://example.test/alice [Warning: this rule may return false matches]\n"
            )
        );
    }

    #[test]
    fn pipe_contains_only_the_profile_url() {
        let mut output = Vec::new();
        let mut report = Report::pipe(Box::new(&mut output));
        report.text_notice(format_args!("summary")).unwrap();
        report.record(&finding()).unwrap();
        report.finish().unwrap();
        assert_eq!(output, b"https://example.test/alice\n");
    }

    #[test]
    fn json_report_frames_multiple_findings_in_one_array() {
        let mut output = Vec::new();
        let mut report = Report::json(Box::new(&mut output)).unwrap();
        report.record(&finding()).unwrap();
        report.record(&finding()).unwrap();
        report.finish().unwrap();
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&output).unwrap();
        assert_eq!(rows.len(), 2);
    }
}
