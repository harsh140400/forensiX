"""
ForensiX - Metadata Extraction Service
EXIF from images, document metadata from PDF/DOCX, file signatures
"""
import os
import json
import struct
import logging
import subprocess
from typing import Dict, Any, Optional
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# File signature database (magic bytes)
FILE_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "PNG Image",
    b"\xff\xd8\xff": "JPEG Image",
    b"GIF87a": "GIF Image (87a)",
    b"GIF89a": "GIF Image (89a)",
    b"BM": "BMP Image",
    b"II*\x00": "TIFF Image (Little Endian)",
    b"MM\x00*": "TIFF Image (Big Endian)",
    b"\x00\x00\x01\x00": "Windows Icon",
    b"MZ": "Windows PE Executable",
    b"\x7fELF": "ELF Executable (Linux)",
    b"PK\x03\x04": "ZIP Archive / Office Document",
    b"Rar!\x1a\x07": "RAR Archive",
    b"\x1f\x8b": "GZIP Compressed",
    b"BZh": "BZIP2 Compressed",
    b"\xfd7zXZ\x00": "XZ Compressed",
    b"%PDF": "PDF Document",
    b"\xd0\xcf\x11\xe0": "Microsoft Office (OLE)",
    b"SQLite format": "SQLite Database",
    b"\x52\x61\x72\x21": "RAR Archive",
    b"7z\xbc\xaf\x27\x1c": "7-Zip Archive",
    b"\xca\xfe\xba\xbe": "Java Class File",
    b"\x4d\x54\x68\x64": "MIDI Audio",
    b"ID3": "MP3 Audio",
    b"fLaC": "FLAC Audio",
    b"OggS": "OGG Audio/Video",
    b"\x1a\x45\xdf\xa3": "WebM/MKV Video",
    b"ftyp": "MP4/M4V Video",
    b"\x00\x00\x00\x0c\x6a\x50\x20\x20": "JPEG 2000",
    b"RIFF": "WAV Audio or AVI Video",
    b"\x25\x21\x50\x53": "PostScript",
}


class MetadataService:
    """Extract metadata from various file types."""

    def identify_file_type(self, file_path: str) -> Dict[str, Any]:
        """Identify file type using magic bytes."""
        try:
            with open(file_path, "rb") as f:
                header = f.read(32)
                f.seek(0, 2)
                file_size = f.tell()

            identified_type = "Unknown"
            matched_signature = None
            for sig, file_type in FILE_SIGNATURES.items():
                if header[:len(sig)] == sig:
                    identified_type = file_type
                    matched_signature = sig.hex()
                    break

            extension = Path(file_path).suffix.lower()
            return {
                "identified_type": identified_type,
                "extension": extension,
                "magic_bytes": header[:16].hex(),
                "matched_signature": matched_signature,
                "file_size": file_size,
                "size_human": self._human_size(file_size),
            }
        except Exception as e:
            return {"error": str(e)}

    def _human_size(self, size: int) -> str:
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if size < 1024:
                return f"{size:.2f} {unit}"
            size /= 1024
        return f"{size:.2f} PB"

    def extract_exif(self, file_path: str) -> Dict[str, Any]:
        """Extract EXIF metadata from images."""
        # Try ExifTool first
        exiftool_result = self._exiftool_extract(file_path)
        if exiftool_result and not exiftool_result.get("error"):
            return exiftool_result

        # Fallback to Pillow
        return self._pillow_exif(file_path)

    def _exiftool_extract(self, file_path: str) -> Dict[str, Any]:
        """Use ExifTool for comprehensive metadata extraction."""
        try:
            result = subprocess.run(
                ["exiftool", "-json", "-all", file_path],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                data = json.loads(result.stdout)
                if data:
                    metadata = data[0]
                    # Remove file path info for security
                    metadata.pop("SourceFile", None)
                    return {"source": "exiftool", "metadata": metadata, "field_count": len(metadata)}
        except FileNotFoundError:
            logger.warning("ExifTool not installed")
        except Exception as e:
            logger.error(f"ExifTool error: {e}")
        return {"error": "ExifTool unavailable"}

    def _pillow_exif(self, file_path: str) -> Dict[str, Any]:
        """Extract EXIF using Pillow library."""
        try:
            from PIL import Image
            from PIL.ExifTags import TAGS, GPSTAGS

            img = Image.open(file_path)
            exif_raw = img._getexif()
            
            if not exif_raw:
                return {
                    "source": "pillow",
                    "metadata": {
                        "ImageWidth": img.width,
                        "ImageHeight": img.height,
                        "ImageMode": img.mode,
                        "ImageFormat": img.format,
                    },
                    "gps_data": None,
                    "note": "No EXIF data embedded"
                }

            metadata = {}
            gps_info = {}
            
            for tag_id, value in exif_raw.items():
                tag = TAGS.get(tag_id, str(tag_id))
                if tag == "GPSInfo":
                    for gps_tag_id, gps_value in value.items():
                        gps_tag = GPSTAGS.get(gps_tag_id, str(gps_tag_id))
                        gps_info[gps_tag] = str(gps_value)
                else:
                    try:
                        metadata[tag] = str(value)[:200]
                    except Exception:
                        pass

            # Convert GPS to decimal degrees
            gps_coords = None
            if gps_info.get("GPSLatitude") and gps_info.get("GPSLongitude"):
                try:
                    gps_coords = self._parse_gps(gps_info)
                except Exception:
                    pass

            return {
                "source": "pillow",
                "metadata": metadata,
                "gps_info": gps_info,
                "gps_coordinates": gps_coords,
                "image_info": {
                    "width": img.width,
                    "height": img.height,
                    "mode": img.mode,
                    "format": img.format,
                },
                "field_count": len(metadata),
                "has_gps": bool(gps_info),
                "privacy_concern": bool(gps_info),
            }
        except ImportError:
            return {"error": "Pillow not available", "source": "none"}
        except Exception as e:
            return {"error": str(e), "source": "pillow_error"}

    def _parse_gps(self, gps_info: dict) -> Optional[Dict[str, float]]:
        """Parse GPS IFD to decimal coordinates."""
        def dms_to_decimal(dms_str: str, ref: str) -> float:
            dms_str = dms_str.replace("(", "").replace(")", "")
            parts = dms_str.split(",")
            if len(parts) >= 3:
                d = eval(parts[0])
                m = eval(parts[1])
                s = eval(parts[2])
                decimal = float(d) + float(m) / 60 + float(s) / 3600
                if ref in ["S", "W"]:
                    decimal = -decimal
                return round(decimal, 6)
            return 0.0

        try:
            lat = dms_to_decimal(gps_info.get("GPSLatitude", "0"), gps_info.get("GPSLatitudeRef", "N"))
            lon = dms_to_decimal(gps_info.get("GPSLongitude", "0"), gps_info.get("GPSLongitudeRef", "E"))
            return {"latitude": lat, "longitude": lon}
        except Exception:
            return None

    def extract_pdf_metadata(self, file_path: str) -> Dict[str, Any]:
        """Extract metadata from PDF files."""
        try:
            from pypdf import PdfReader
            reader = PdfReader(file_path)
            meta = reader.metadata or {}

            metadata = {}
            for key, value in meta.items():
                clean_key = key.lstrip("/")
                metadata[clean_key] = str(value)

            # Extract text sample
            text_sample = ""
            try:
                for page in reader.pages[:2]:
                    text_sample += page.extract_text()[:500]
            except Exception:
                pass

            return {
                "source": "pypdf",
                "metadata": metadata,
                "page_count": len(reader.pages),
                "is_encrypted": reader.is_encrypted,
                "text_sample": text_sample[:500],
                "author": metadata.get("Author", "Unknown"),
                "creator": metadata.get("Creator", "Unknown"),
                "producer": metadata.get("Producer", "Unknown"),
                "creation_date": metadata.get("CreationDate", "Unknown"),
                "modification_date": metadata.get("ModDate", "Unknown"),
                "field_count": len(metadata),
            }
        except ImportError:
            return {"error": "pypdf not available"}
        except Exception as e:
            return {"error": str(e)}

    def extract_docx_metadata(self, file_path: str) -> Dict[str, Any]:
        """Extract metadata from DOCX files."""
        try:
            from docx import Document
            doc = Document(file_path)
            props = doc.core_properties

            metadata = {
                "author": str(props.author or ""),
                "last_modified_by": str(props.last_modified_by or ""),
                "created": props.created.isoformat() if props.created else None,
                "modified": props.modified.isoformat() if props.modified else None,
                "title": str(props.title or ""),
                "subject": str(props.subject or ""),
                "description": str(props.description or ""),
                "keywords": str(props.keywords or ""),
                "category": str(props.category or ""),
                "revision": props.revision,
            }

            # Content stats
            paragraph_count = len(doc.paragraphs)
            word_count = sum(len(p.text.split()) for p in doc.paragraphs)
            text_sample = "\n".join(p.text for p in doc.paragraphs[:5] if p.text)

            return {
                "source": "python-docx",
                "metadata": metadata,
                "paragraph_count": paragraph_count,
                "word_count": word_count,
                "text_sample": text_sample[:500],
                "field_count": len(metadata),
            }
        except ImportError:
            return {"error": "python-docx not available"}
        except Exception as e:
            return {"error": str(e)}

    def extract_all_metadata(self, file_path: str) -> Dict[str, Any]:
        """Auto-detect file type and extract appropriate metadata."""
        file_info = self.identify_file_type(file_path)
        extension = Path(file_path).suffix.lower()
        identified = file_info.get("identified_type", "")

        result = {"file_info": file_info, "extraction_time": datetime.now().isoformat()}

        if "image" in identified.lower() or extension in [".jpg", ".jpeg", ".png", ".tiff", ".bmp", ".gif"]:
            result["exif"] = self.extract_exif(file_path)
            result["type"] = "image"
        elif extension == ".pdf" or "PDF" in identified:
            result["document"] = self.extract_pdf_metadata(file_path)
            result["type"] = "pdf"
        elif extension in [".docx", ".doc"]:
            result["document"] = self.extract_docx_metadata(file_path)
            result["type"] = "docx"
        else:
            result["exif"] = self._exiftool_extract(file_path)
            result["type"] = "generic"

        return result


metadata_service = MetadataService()
