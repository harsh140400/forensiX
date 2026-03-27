"""
ForensiX - Report Generation Service
Professional forensic PDF report generation using ReportLab
"""
import os
import json
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

REPORTS_DIR = "./reports"
os.makedirs(REPORTS_DIR, exist_ok=True)


class ReportGenerationService:
    """Generate professional PDF forensic reports."""

    # Color palette
    DARK_NAVY = (0.05, 0.08, 0.15)
    CYBER_GREEN = (0.0, 0.9, 0.5)
    ACCENT_BLUE = (0.0, 0.6, 1.0)
    LIGHT_GRAY = (0.85, 0.87, 0.90)
    RED_ALERT = (0.9, 0.15, 0.15)
    ORANGE_WARN = (0.95, 0.55, 0.0)

    def generate_report(
        self,
        case: Any,
        evidence_list: List[Any],
        analysis_results: List[Any],
        report_config: Dict[str, Any],
        author: Any,
    ) -> str:
        """Generate a complete PDF forensic report."""
        try:
            from reportlab.lib.pagesizes import A4, letter
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch, cm
            from reportlab.lib import colors
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                PageBreak, HRFlowable, KeepTogether
            )
            from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT, TA_JUSTIFY

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"forensix_report_{case.case_number}_{timestamp}.pdf"
            filepath = os.path.join(REPORTS_DIR, filename)

            doc = SimpleDocTemplate(
                filepath,
                pagesize=A4,
                rightMargin=2 * cm,
                leftMargin=2 * cm,
                topMargin=2 * cm,
                bottomMargin=2 * cm,
            )

            styles = getSampleStyleSheet()
            story = []

            # Custom styles
            title_style = ParagraphStyle(
                "ForensiXTitle",
                parent=styles["Title"],
                fontSize=28,
                textColor=colors.Color(*self.DARK_NAVY),
                spaceAfter=6,
                fontName="Helvetica-Bold",
            )
            heading1_style = ParagraphStyle(
                "ForensiXH1",
                parent=styles["Heading1"],
                fontSize=16,
                textColor=colors.Color(*self.DARK_NAVY),
                fontName="Helvetica-Bold",
                spaceBefore=16,
                spaceAfter=8,
                borderPad=4,
            )
            heading2_style = ParagraphStyle(
                "ForensiXH2",
                parent=styles["Heading2"],
                fontSize=13,
                textColor=colors.Color(*self.ACCENT_BLUE),
                fontName="Helvetica-Bold",
                spaceBefore=12,
                spaceAfter=6,
            )
            body_style = ParagraphStyle(
                "ForensiXBody",
                parent=styles["Normal"],
                fontSize=10,
                leading=14,
                textColor=colors.Color(0.1, 0.1, 0.15),
                fontName="Helvetica",
                spaceAfter=6,
            )
            mono_style = ParagraphStyle(
                "ForensiXMono",
                parent=styles["Normal"],
                fontSize=8,
                fontName="Courier",
                textColor=colors.Color(0.1, 0.1, 0.15),
                backColor=colors.Color(0.95, 0.95, 0.97),
                leftIndent=10,
                rightIndent=10,
                spaceAfter=4,
            )
            alert_style = ParagraphStyle(
                "ForensiXAlert",
                parent=styles["Normal"],
                fontSize=10,
                textColor=colors.Color(*self.RED_ALERT),
                fontName="Helvetica-Bold",
                spaceAfter=4,
            )

            # ─── COVER PAGE ───────────────────────────────────────────────────

            story.append(Spacer(1, 1.5 * inch))
            story.append(Paragraph("🔬 FORENSIX", title_style))
            story.append(Paragraph("DIGITAL FORENSICS REPORT", ParagraphStyle(
                "subtitle", parent=styles["Normal"], fontSize=18,
                textColor=colors.Color(*self.ACCENT_BLUE), fontName="Helvetica-Bold",
                alignment=TA_LEFT,
            )))
            story.append(HRFlowable(width="100%", thickness=2, color=colors.Color(*self.CYBER_GREEN)))
            story.append(Spacer(1, 0.3 * inch))

            # Cover metadata table
            cover_data = [
                ["CASE NUMBER", case.case_number],
                ["CASE TITLE", case.title],
                ["CLASSIFICATION", report_config.get("classification", "CONFIDENTIAL")],
                ["PRIORITY", case.priority.upper()],
                ["STATUS", case.status.upper()],
                ["INVESTIGATOR", author.full_name],
                ["DEPARTMENT", author.department or "Digital Forensics Unit"],
                ["REPORT DATE", datetime.now().strftime("%B %d, %Y")],
                ["REPORT TIME", datetime.now().strftime("%H:%M:%S UTC")],
            ]
            cover_table = Table(cover_data, colWidths=[4 * cm, 13 * cm])
            cover_table.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.Color(*self.DARK_NAVY)),
                ("TEXTCOLOR", (1, 0), (1, -1), colors.Color(0.2, 0.2, 0.25)),
                ("BACKGROUND", (0, 0), (-1, 0), colors.Color(0.92, 0.95, 1.0)),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.Color(0.97, 0.97, 0.99), colors.white]),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.Color(0.8, 0.8, 0.85)),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]))
            story.append(cover_table)
            story.append(Spacer(1, 0.5 * inch))

            # Classification banner
            if report_config.get("classification", "").upper() in ["CONFIDENTIAL", "SECRET", "TOP SECRET"]:
                story.append(Paragraph(
                    f"⚠ {report_config.get('classification', 'CONFIDENTIAL').upper()} - HANDLE WITH CARE",
                    ParagraphStyle("banner", parent=styles["Normal"], fontSize=12,
                                   fontName="Helvetica-Bold", textColor=colors.Color(*self.RED_ALERT),
                                   alignment=TA_CENTER)
                ))

            story.append(PageBreak())

            # ─── TABLE OF CONTENTS ───────────────────────────────────────────

            story.append(Paragraph("TABLE OF CONTENTS", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.2 * inch))

            toc_items = [
                "1. Executive Summary",
                "2. Case Information",
                "3. Methodology",
                "4. Evidence Inventory",
                "5. Analysis Findings",
                "6. File Analysis Results",
                "7. Indicators of Compromise (IOCs)",
                "8. Timeline of Events",
                "9. Conclusions",
                "10. Recommendations",
                "Appendix A: Hash Values",
                "Appendix B: Raw Analysis Data",
            ]
            for item in toc_items:
                story.append(Paragraph(f"  {item}", body_style))

            story.append(PageBreak())

            # ─── EXECUTIVE SUMMARY ───────────────────────────────────────────

            story.append(Paragraph("1. EXECUTIVE SUMMARY", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.15 * inch))

            exec_summary = report_config.get("executive_summary") or (
                f"This digital forensics report documents the findings from investigation case "
                f"{case.case_number}: '{case.title}'. The investigation analyzed "
                f"{len(evidence_list)} piece(s) of digital evidence using industry-standard "
                f"forensic methodologies. A total of {len(analysis_results)} forensic analyses "
                f"were performed. "
                f"{'Suspicious activity was detected during the investigation.' if any(r.is_suspicious for r in analysis_results) else 'No immediately suspicious activity was detected.'}"
            )
            story.append(Paragraph(exec_summary, body_style))

            # Key stats boxes
            suspicious_count = sum(1 for r in analysis_results if r.is_suspicious)
            stats_data = [
                [
                    f"{len(evidence_list)}\nEvidence Items",
                    f"{len(analysis_results)}\nAnalyses Run",
                    f"{suspicious_count}\nSuspicious Findings",
                    f"{case.priority.upper()}\nPriority",
                ]
            ]
            stats_table = Table(stats_data, colWidths=[4 * cm] * 4)
            stats_table.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 11),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
                ("BACKGROUND", (0, 0), (0, -1), colors.Color(*self.ACCENT_BLUE)),
                ("BACKGROUND", (1, 0), (1, -1), colors.Color(*self.DARK_NAVY)),
                ("BACKGROUND", (2, 0), (2, -1), colors.Color(*self.RED_ALERT) if suspicious_count > 0 else colors.Color(0.1, 0.6, 0.1)),
                ("BACKGROUND", (3, 0), (3, -1), colors.Color(*self.ORANGE_WARN)),
                ("ROWHEIGHT", (0, 0), (-1, -1), 50),
                ("PADDING", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 1, colors.white),
                ("ROUNDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(Spacer(1, 0.2 * inch))
            story.append(stats_table)

            story.append(PageBreak())

            # ─── CASE INFORMATION ─────────────────────────────────────────────

            story.append(Paragraph("2. CASE INFORMATION", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.15 * inch))

            case_info = [
                ["Field", "Value"],
                ["Case Number", case.case_number],
                ["Title", case.title],
                ["Status", case.status.replace("_", " ").title()],
                ["Priority", case.priority.title()],
                ["Category", case.category or "Not specified"],
                ["Location", case.location or "Not specified"],
                ["Incident Date", str(case.incident_date)[:10] if case.incident_date else "Unknown"],
                ["Investigation Started", str(case.created_at)[:10]],
                ["Lead Investigator", author.full_name],
                ["Badge Number", author.badge_number or "N/A"],
            ]
            if case.description:
                case_info.append(["Description", case.description[:200]])

            case_table = Table(case_info, colWidths=[5 * cm, 12 * cm])
            case_table.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("BACKGROUND", (0, 0), (-1, 0), colors.Color(*self.DARK_NAVY)),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
                ("TEXTCOLOR", (0, 1), (0, -1), colors.Color(*self.DARK_NAVY)),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.Color(0.97, 0.97, 0.99), colors.white]),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.Color(0.8, 0.8, 0.85)),
                ("PADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(case_table)

            # ─── METHODOLOGY ──────────────────────────────────────────────────

            story.append(PageBreak())
            story.append(Paragraph("3. METHODOLOGY", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.15 * inch))

            methodology = report_config.get("methodology") or (
                "The investigation followed industry-standard digital forensics procedures:\n\n"
                "• Evidence Acquisition: Digital evidence was collected and preserved using "
                "forensically sound methods to maintain chain of custody integrity.\n\n"
                "• Hash Verification: Cryptographic hashes (MD5, SHA-256) were computed for "
                "all evidence to ensure integrity throughout the investigation.\n\n"
                "• Non-Destructive Analysis: All analysis was performed on forensic copies "
                "to preserve original evidence.\n\n"
                "• Automated Scanning: YARA rules and signature databases were used for "
                "malware detection and IOC identification.\n\n"
                "• Documentation: All findings, commands, and observations were logged "
                "with timestamps for evidentiary purposes."
            )
            story.append(Paragraph(methodology.replace("\n\n", "<br/><br/>").replace("•", "&#8226;"), body_style))

            # ─── EVIDENCE INVENTORY ───────────────────────────────────────────

            story.append(PageBreak())
            story.append(Paragraph("4. EVIDENCE INVENTORY", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.15 * inch))

            if evidence_list:
                ev_data = [["#", "Filename", "Type", "Size", "MD5 Hash", "Status"]]
                for i, ev in enumerate(evidence_list, 1):
                    size_str = self._format_size(ev.file_size or 0)
                    ev_data.append([
                        str(i),
                        ev.original_filename[:30],
                        ev.file_type.replace("_", " ").title(),
                        size_str,
                        (ev.md5_hash or "N/A")[:16] + "...",
                        ev.status.upper(),
                    ])
                ev_table = Table(ev_data, colWidths=[0.8*cm, 5*cm, 3*cm, 2*cm, 3.5*cm, 2.5*cm])
                ev_table.setStyle(TableStyle([
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.Color(*self.DARK_NAVY)),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.Color(0.97, 0.97, 0.99), colors.white]),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.Color(0.8, 0.8, 0.85)),
                    ("PADDING", (0, 0), (-1, -1), 6),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("ALIGN", (1, 0), (1, -1), "LEFT"),
                ]))
                story.append(ev_table)
            else:
                story.append(Paragraph("No evidence items recorded for this case.", body_style))

            # ─── ANALYSIS FINDINGS ────────────────────────────────────────────

            story.append(PageBreak())
            story.append(Paragraph("5. ANALYSIS FINDINGS", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.15 * inch))

            for result in analysis_results[:20]:
                story.append(Paragraph(f"■ {result.analysis_name}", heading2_style))
                
                if result.is_suspicious:
                    story.append(Paragraph(f"⚠ SUSPICIOUS — Severity: {(result.severity or 'unknown').upper()}", alert_style))
                
                if result.result_summary:
                    story.append(Paragraph(result.result_summary, body_style))
                
                # Show key findings
                if result.findings:
                    try:
                        findings_data = json.loads(result.findings)
                        if isinstance(findings_data, list):
                            for finding in findings_data[:5]:
                                story.append(Paragraph(f"• {finding}", body_style))
                    except Exception:
                        story.append(Paragraph(str(result.findings)[:300], mono_style))

                story.append(Spacer(1, 0.1 * inch))

            # ─── CONCLUSIONS & RECOMMENDATIONS ───────────────────────────────

            story.append(PageBreak())
            story.append(Paragraph("9. CONCLUSIONS", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.15 * inch))

            conclusions = report_config.get("conclusions") or (
                f"Based on the forensic analysis conducted on case {case.case_number}, "
                f"the following conclusions were reached: "
                f"{len(evidence_list)} items of digital evidence were examined. "
                f"{'Indicators of compromise were identified, suggesting potential malicious activity.' if suspicious_count > 0 else 'No definitive indicators of compromise were identified at this time.'} "
                f"The investigation remains {'open' if case.status != 'closed' else 'closed'} "
                f"pending further review."
            )
            story.append(Paragraph(conclusions, body_style))

            story.append(Spacer(1, 0.3 * inch))
            story.append(Paragraph("10. RECOMMENDATIONS", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.15 * inch))

            recommendations = report_config.get("recommendations") or (
                "Based on the findings, the following recommendations are made:\n\n"
                "• Continue monitoring affected systems for additional indicators.\n"
                "• Preserve all identified evidence in accordance with legal requirements.\n"
                "• Coordinate with legal counsel before taking remediation action.\n"
                "• Review and update security controls to prevent recurrence."
            )
            story.append(Paragraph(recommendations.replace("\n\n", "<br/><br/>").replace("•", "&#8226;"), body_style))

            # ─── APPENDIX A: HASH VALUES ──────────────────────────────────────

            story.append(PageBreak())
            story.append(Paragraph("APPENDIX A: HASH VERIFICATION TABLE", heading1_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.Color(*self.LIGHT_GRAY)))
            story.append(Spacer(1, 0.15 * inch))
            story.append(Paragraph(
                "The following cryptographic hashes were computed to verify evidence integrity:",
                body_style
            ))
            story.append(Spacer(1, 0.1 * inch))

            if evidence_list:
                hash_data = [["Filename", "MD5", "SHA-256"]]
                for ev in evidence_list:
                    hash_data.append([
                        ev.original_filename[:25],
                        ev.md5_hash or "N/A",
                        (ev.sha256_hash or "N/A")[:32] + "...",
                    ])
                hash_table = Table(hash_data, colWidths=[5*cm, 5*cm, 7*cm])
                hash_table.setStyle(TableStyle([
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTNAME", (0, 1), (-1, -1), "Courier"),
                    ("FONTSIZE", (0, 0), (-1, 0), 9),
                    ("FONTSIZE", (0, 1), (-1, -1), 7),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.Color(*self.DARK_NAVY)),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.Color(0.97, 0.97, 0.99), colors.white]),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.Color(0.8, 0.8, 0.85)),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("WORDWRAP", (0, 0), (-1, -1), True),
                ]))
                story.append(hash_table)

            # ─── FOOTER / SIGNATURE BLOCK ─────────────────────────────────────

            story.append(PageBreak())
            story.append(Spacer(1, 1 * inch))
            story.append(HRFlowable(width="100%", thickness=2, color=colors.Color(*self.DARK_NAVY)))
            story.append(Spacer(1, 0.2 * inch))
            story.append(Paragraph("DIGITAL SIGNATURE & AUTHENTICATION", heading2_style))
            sig_data = [
                ["Prepared By:", author.full_name, "Date:", datetime.now().strftime("%Y-%m-%d")],
                ["Title:", "Digital Forensic Analyst", "Badge:", author.badge_number or "N/A"],
                ["Signature:", "_" * 30, "Case #:", case.case_number],
            ]
            sig_table = Table(sig_data, colWidths=[3*cm, 7*cm, 2.5*cm, 5*cm])
            sig_table.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.Color(0.85, 0.85, 0.90)),
            ]))
            story.append(sig_table)
            story.append(Spacer(1, 0.5 * inch))
            story.append(Paragraph(
                f"This report was generated by ForensiX Digital Forensics Platform v1.0 "
                f"on {datetime.now().strftime('%Y-%m-%d at %H:%M:%S UTC')}. "
                f"This document is {report_config.get('classification', 'CONFIDENTIAL')} "
                f"and should be handled accordingly.",
                ParagraphStyle("footer_note", parent=styles["Normal"], fontSize=8,
                               textColor=colors.Color(0.5, 0.5, 0.55), fontName="Helvetica")
            ))

            # Build PDF
            doc.build(story)
            logger.info(f"PDF report generated: {filepath}")
            return filepath

        except ImportError:
            logger.warning("ReportLab not installed - generating text report")
            return self._generate_text_report(case, evidence_list, analysis_results, report_config, author)
        except Exception as e:
            logger.error(f"PDF generation error: {e}")
            raise

    def _generate_text_report(self, case, evidence_list, analysis_results, report_config, author) -> str:
        """Fallback text report generation."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"forensix_report_{case.case_number}_{timestamp}.txt"
        filepath = os.path.join(REPORTS_DIR, filename)

        lines = [
            "=" * 80,
            "FORENSIX DIGITAL FORENSICS REPORT",
            "=" * 80,
            f"Case Number: {case.case_number}",
            f"Title: {case.title}",
            f"Status: {case.status}",
            f"Priority: {case.priority}",
            f"Investigator: {author.full_name}",
            f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "EXECUTIVE SUMMARY",
            "-" * 40,
            report_config.get("executive_summary", "See full report for details."),
            "",
            "EVIDENCE INVENTORY",
            "-" * 40,
        ]
        for i, ev in enumerate(evidence_list, 1):
            lines.append(f"{i}. {ev.original_filename} ({ev.file_type}) - MD5: {ev.md5_hash or 'N/A'}")

        lines.extend(["", "ANALYSIS RESULTS", "-" * 40])
        for r in analysis_results:
            lines.append(f"- {r.analysis_name}: {r.status} {'[SUSPICIOUS]' if r.is_suspicious else ''}")
            if r.result_summary:
                lines.append(f"  {r.result_summary}")

        lines.extend([
            "", "=" * 80,
            f"Generated by ForensiX v1.0 at {datetime.now().isoformat()}",
            "=" * 80,
        ])

        with open(filepath, "w") as f:
            f.write("\n".join(lines))

        return filepath

    def _format_size(self, size: int) -> str:
        for unit in ["B", "KB", "MB", "GB"]:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"


report_service = ReportGenerationService()
