//! Internal context-aware error reporting and single-line flattening helpers.

use rootcause::{
    Report, ReportRef,
    handlers::{AttachmentFormattingPlacement, FormattingFunction},
    hooks::{Hooks, builtin_hooks::location::Location, report_formatter::ReportFormatter},
    markers::{Dynamic, Local, Uncloneable},
    prelude::*,
    report_attachment::ReportAttachmentRef,
};
use std::fmt::{self, Write as _};

/// Installs process-wide `rootcause` hooks (source locations and leaf tracing span capture).
///
/// Safe to call more than once; subsequent calls are no-ops.
pub fn install_hooks() {
    let _ = Hooks::new()
        .report_creation_hook(rootcause_tracing::SpanCollector {
            capture_span_for_reports_with_children: false,
        })
        .install();
}

/// Formats a [`Report`] into a single-line representation suitable for structured tracing logs.
pub fn flatten<C: ?Sized, O, T>(report: &Report<C, O, T>) -> impl fmt::Display + '_ {
    report.format_with(&FlatReportFormatter)
}

/// Combines two fallible outcomes, preserving both errors as a single report tree when both fail.
pub(crate) fn combine_reports(
    first: rootcause::Result<()>,
    second: rootcause::Result<()>,
) -> rootcause::Result<()> {
    match (first, second) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(report), Ok(())) | (Ok(()), Err(report)) => Err(report),
        (Err(mut primary), Err(secondary)) => {
            primary.children_mut().push(secondary.into_cloneable());
            Err(primary)
        }
    }
}

/// Flattens a spawned `JoinHandle` / `JoinSet` outcome into a single `rootcause::Result`.
#[track_caller]
pub(crate) fn flatten_join(
    outcome: Result<rootcause::Result<()>, tokio::task::JoinError>,
    context: &'static str,
) -> rootcause::Result<()> {
    match outcome {
        Ok(result) => result,
        Err(join_error) => Err(report!(join_error).context(context).into_dynamic()),
    }
}

/// Renders a `rootcause` report tree onto a single line without box-drawing or embedded newlines.
#[derive(Debug)]
pub struct FlatReportFormatter;

impl ReportFormatter for FlatReportFormatter {
    fn format_reports(
        &self,
        reports: &[ReportRef<'_, Dynamic, Uncloneable, Local>],
        formatter: &mut fmt::Formatter<'_>,
        function: FormattingFunction,
    ) -> fmt::Result {
        for (idx, report) in reports.iter().enumerate() {
            if idx > 0 {
                formatter.write_str("; ")?;
            }
            format_node(*report, None, formatter, function)?;
        }
        Ok(())
    }
}

fn format_node(
    report: ReportRef<'_, Dynamic, Uncloneable, Local>,
    parent_location: Option<Location>,
    formatter: &mut fmt::Formatter<'_>,
    function: FormattingFunction,
) -> fmt::Result {
    let mut line = SingleLine::new(formatter, "; ");
    match function {
        FormattingFunction::Display => write!(line, "{}", report.format_current_context())?,
        FormattingFunction::Debug => write!(line, "{:?}", report.format_current_context())?,
    }

    let current_location = report.attachments().iter().find_map(|attachment| {
        attachment
            .inner_as_any()
            .downcast_ref::<Location>()
            .copied()
    });

    let mut wrote_attachment = false;
    for attachment in report.attachments().iter() {
        if !should_format_attachment(attachment, parent_location, function) {
            continue;
        }
        if !wrote_attachment {
            formatter.write_str(" [")?;
            wrote_attachment = true;
        } else {
            formatter.write_str(", ")?;
        }
        format_attachment(attachment, formatter, function)?;
    }
    if wrote_attachment {
        formatter.write_char(']')?;
    }

    let next_parent_location = current_location.or(parent_location);
    let children = report.children();
    match children.len() {
        0 => Ok(()),
        1 => {
            formatter.write_str(": ")?;
            let child = children.get(0).expect("single child present");
            format_node(
                child.into_uncloneable().into_local(),
                next_parent_location,
                formatter,
                function,
            )
        }
        _ => {
            formatter.write_str(": [")?;
            for (idx, child) in children.iter().enumerate() {
                if idx > 0 {
                    formatter.write_str("; ")?;
                }
                format_node(
                    child.into_uncloneable().into_local(),
                    next_parent_location,
                    formatter,
                    function,
                )?;
            }
            formatter.write_char(']')
        }
    }
}

fn should_format_attachment(
    attachment: ReportAttachmentRef<'_, Dynamic>,
    parent_location: Option<Location>,
    function: FormattingFunction,
) -> bool {
    if let Some(location) = attachment.inner_as_any().downcast_ref::<Location>()
        && parent_location == Some(*location)
    {
        return false;
    }
    !matches!(
        attachment.preferred_formatting_style(function).placement,
        AttachmentFormattingPlacement::Hidden | AttachmentFormattingPlacement::Opaque
    )
}

fn format_attachment(
    attachment: ReportAttachmentRef<'_, Dynamic>,
    formatter: &mut fmt::Formatter<'_>,
    function: FormattingFunction,
) -> fmt::Result {
    if let Some(location) = attachment.inner_as_any().downcast_ref::<Location>() {
        return write!(formatter, "at {location}");
    }
    if attachment.inner_as_any().is::<tracing::Span>() {
        formatter.write_str("span=")?;
        let mut line = SingleLine::new(formatter, " < ");
        return write!(line, "{}", attachment.format_inner());
    }
    let mut line = SingleLine::new(formatter, "; ");
    match attachment.preferred_formatting_style(function).function {
        FormattingFunction::Display => write!(line, "{}", attachment.format_inner()),
        FormattingFunction::Debug => write!(line, "{:?}", attachment.format_inner()),
    }
}

struct SingleLine<'a, 'b> {
    formatter: &'a mut fmt::Formatter<'b>,
    separator: &'static str,
    pending_separator: bool,
    wrote_any: bool,
}

impl<'a, 'b> SingleLine<'a, 'b> {
    fn new(formatter: &'a mut fmt::Formatter<'b>, separator: &'static str) -> Self {
        Self {
            formatter,
            separator,
            pending_separator: false,
            wrote_any: false,
        }
    }
}

impl fmt::Write for SingleLine<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for (idx, segment) in text.split(['\r', '\n']).enumerate() {
            if idx > 0 {
                self.pending_separator = true;
            }
            if !segment.is_empty() {
                if self.pending_separator && self.wrote_any {
                    self.formatter.write_str(self.separator)?;
                }
                self.pending_separator = false;
                self.formatter.write_str(segment)?;
                self.wrote_any = true;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::Instrument;
    use tracing_subscriber::prelude::*;

    #[test]
    fn flatten_collapses_chain_attachments_and_newlines_onto_one_line() {
        let err = Err::<(), _>(std::io::Error::other("first line\nsecond line"))
            .context("bind socket")
            .attach("service=gp")
            .attach("address=127.0.0.1:29900")
            .unwrap_err();
        let flat = flatten(&err).to_string();
        assert!(
            !flat.contains('\n'),
            "flattened report contained newline: {flat}"
        );
        assert!(flat.contains("bind socket"));
        assert!(flat.contains("service=gp"));
        assert!(flat.contains("address=127.0.0.1:29900"));
        assert!(flat.contains("first line; second line"));
    }

    #[test]
    fn flatten_formats_multi_child_tree_on_one_line() {
        let mut root = report!("shutdown failed").into_dynamic();
        root.children_mut()
            .push(report!("frontend stopped").into_dynamic().into_cloneable());
        root.children_mut()
            .push(report!("network panicked").into_dynamic().into_cloneable());
        let flat = flatten(&root).to_string();
        assert!(!flat.contains('\n'));
        assert!(flat.contains("shutdown failed"));
        assert!(flat.contains("frontend stopped"));
        assert!(flat.contains("network panicked"));
    }

    #[tokio::test]
    async fn flatten_preserves_captured_tracing_span_across_join_set() {
        install_hooks();
        let subscriber = tracing_subscriber::registry().with(rootcause_tracing::RootcauseLayer);
        let dispatch = tracing::Dispatch::new(subscriber);
        let _guard = tracing::dispatcher::set_default(&dispatch);

        let mut set = tokio::task::JoinSet::new();
        let span = tracing::info_span!("session", service = "gp");
        let dispatch_clone = dispatch.clone();
        set.spawn(
            async move {
                let _inner = tracing::dispatcher::set_default(&dispatch_clone);
                Err::<(), _>(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "peer reset",
                ))
                .context("close gp session")
                .map_err(Report::into_dynamic)
            }
            .instrument(span),
        );

        let report = set.join_next().await.unwrap().unwrap().unwrap_err();
        let flat = flatten(&report).to_string();
        assert!(
            !flat.contains('\n'),
            "flattened report contained newline: {flat}"
        );
        assert!(flat.contains("close gp session"), "missing context: {flat}");
        assert!(flat.contains("peer reset"), "missing cause: {flat}");
        assert!(
            flat.contains("span=session{service=\"gp\"}"),
            "missing captured tracing span: {flat}"
        );
    }

    #[test]
    fn decode_report_preserves_prost_cause_without_disclosing_payload_secrets() {
        let mut malformed = vec![0x0a, 0xff];
        malformed.extend_from_slice(b"SECRET_TICKET_VALUE");
        let report = crate::rpc::decode_report::<crate::api::LoginRequest>(&malformed).unwrap_err();
        assert_eq!(*report.current_context(), crate::rpc::Failure::Protocol);
        let flat = flatten(&report).to_string();
        assert!(!flat.contains('\n'), "report was not flattened: {flat}");
        assert!(flat.contains("protocol"), "{flat}");
        assert!(flat.contains("malformed protobuf payload"), "{flat}");
        assert!(
            !flat.contains("SECRET_TICKET_VALUE"),
            "report disclosed payload bytes: {flat}"
        );
    }
}
