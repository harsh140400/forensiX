"""
ForensiX - File Recovery Service
File carving, signature-based recovery, timeline reconstruction
"""
import os
import struct
import logging
import json
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime
from pathlib import Path
import hashlib

logger = logging.getLogger(__name__)

# File carving signatures (header + footer + extension)
FILE_CARVING_SIGNATURES = [
    {"name": "JPEG Image", "ext": "jpg", "header": b"\xff\xd8\xff", "footer": b"\xff\xd9", "max_size": 10*1024*1024},
    {"name": "PNG Image", "ext": "png", "header": b"\x89PNG\r\n\x1a\n", "footer": b"\x00\x00\x00\x00IEND\xaeB`\x82", "max_size": 20*1024*1024},
    {"name": "GIF Image", "ext": "gif", "header": b"GIF87a", "footer": b"\x00\x3b", "max_size": 5*1024*1024},
    {"name": "GIF89a Image", "ext": "gif", "header": b"GIF89a", "footer": b"\x00\x3b", "max_size": 5*1024*1024},
    {"name": "PDF Document", "ext": "pdf", "header": b"%PDF", "footer": b"%%EOF", "max_size": 50*1024*1024},
    {"name": "ZIP Archive", "ext": "zip", "header": b"PK\x03\x04", "footer": b"PK\x05\x06", "max_size": 100*1024*1024},
    {"name": "MP3 Audio", "ext": "mp3", "header": b"ID3", "footer": None, "max_size": 15*1024*1024},
    {"name": "Windows PE", "ext": "exe", "header": b"MZ", "footer": None, "max_size": 50*1024*1024},
    {"name": "ELF Binary", "ext": "elf", "header": b"\x7fELF", "footer": None, "max_size": 50*1024*1024},
    {"name": "BMP Image", "ext": "bmp", "header": b"BM", "footer": None, "max_size": 10*1024*1024},
    {"name": "DOCX Document", "ext": "docx", "header": b"PK\x03\x04\x14\x00\x06\x00", "footer": b"PK\x05\x06", "max_size": 20*1024*1024},
    {"name": "SQLite Database", "ext": "db", "header": b"SQLite format 3\x00", "footer": None, "max_size": 500*1024*1024},
    {"name": "GZIP Archive", "ext": "gz", "header": b"\x1f\x8b\x08", "footer": None, "max_size": 100*1024*1024},
    {"name": "RAR Archive", "ext": "rar", "header": b"Rar!\x1a\x07", "footer": None, "max_size": 100*1024*1024},
    {"name": "7-Zip Archive", "ext": "7z", "header": b"7z\xbc\xaf\x27\x1c", "footer": None, "max_size": 100*1024*1024},
    {"name": "AVI Video", "ext": "avi", "header": b"RIFF", "footer": None, "max_size": 500*1024*1024},
    {"name": "FLAC Audio", "ext": "flac", "header": b"fLaC", "footer": None, "max_size": 50*1024*1024},
    {"name": "OGG Audio", "ext": "ogg", "header": b"OggS", "footer": None, "max_size": 50*1024*1024},
    {"name": "XML Document", "ext": "xml", "header": b"<?xml", "footer": b"</", "max_size": 10*1024*1024},
    {"name": "HTML Document", "ext": "html", "header": b"<!DOCTYPE html", "footer": b"</html>", "max_size": 5*1024*1024},
]


class FileRecoveryService:
    """Digital forensics file recovery engine."""

    def __init__(self, output_dir: str = "./uploads/recovered"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def carve_files(self, image_path: str, case_id: int, progress_callback=None) -> Dict[str, Any]:
        """
        Perform signature-based file carving on a disk image.
        Scans byte-by-byte for file headers and extracts matching data.
        """
        logger.info(f"Starting file carving on: {image_path}")
        start_time = datetime.now()
        
        recovered_files = []
        total_size = os.path.getsize(image_path)
        chunk_size = 512 * 1024  # 512KB chunks
        
        # Output directory for this recovery session
        session_dir = os.path.join(self.output_dir, f"case_{case_id}_{int(start_time.timestamp())}")
        os.makedirs(session_dir, exist_ok=True)
        
        try:
            with open(image_path, "rb") as f:
                offset = 0
                buffer = b""
                file_counter = 0
                
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    
                    buffer = buffer[-64:] + chunk  # Keep small overlap for boundary detection
                    chunk_offset_start = max(0, offset - 64)
                    
                    for sig in FILE_CARVING_SIGNATURES:
                        header = sig["header"]
                        search_pos = 0
                        
                        while True:
                            pos = buffer.find(header, search_pos)
                            if pos == -1:
                                break
                            
                            abs_offset = chunk_offset_start + pos
                            search_pos = pos + 1
                            
                            # Read file data from absolute offset
                            carved = self._carve_file(
                                f, abs_offset, sig, session_dir, file_counter
                            )
                            if carved:
                                recovered_files.append(carved)
                                file_counter += 1
                                logger.debug(f"Carved file: {carved['filename']} at offset {abs_offset}")
                    
                    offset += len(chunk)
                    
                    # Progress callback
                    if progress_callback and total_size > 0:
                        progress = int((offset / total_size) * 100)
                        progress_callback(progress)
                    
                    # Limit recovery to prevent infinite loops in test mode
                    if file_counter >= 200:
                        logger.warning("File carving limit reached (200 files)")
                        break
        
        except Exception as e:
            logger.error(f"File carving error: {e}")
            return {
                "error": str(e),
                "recovered_count": len(recovered_files),
                "recovered_files": recovered_files,
            }
        
        duration = (datetime.now() - start_time).total_seconds()
        
        # Group by file type
        type_summary = {}
        for f in recovered_files:
            ext = f.get("extension", "unknown")
            type_summary[ext] = type_summary.get(ext, 0) + 1
        
        total_size_recovered = sum(f.get("size", 0) for f in recovered_files)
        
        return {
            "status": "completed",
            "image_path": image_path,
            "output_directory": session_dir,
            "recovered_count": len(recovered_files),
            "total_size_recovered": total_size_recovered,
            "total_size_recovered_human": self._human_size(total_size_recovered),
            "duration_seconds": round(duration, 2),
            "type_summary": type_summary,
            "recovered_files": recovered_files,
            "scan_coverage": f"{min(100, int(offset/total_size*100))}%",
        }

    def _carve_file(
        self, file_handle, offset: int, sig: dict,
        output_dir: str, counter: int
    ) -> Optional[Dict[str, Any]]:
        """Extract a single file from disk image at given offset."""
        try:
            file_handle.seek(offset)
            
            # Read up to max_size
            max_size = sig.get("max_size", 10 * 1024 * 1024)
            data = file_handle.read(max_size)
            
            if not data or not data.startswith(sig["header"]):
                return None
            
            # If we have a footer, find it to bound the file
            if sig.get("footer"):
                footer_pos = data.find(sig["footer"])
                if footer_pos > 0:
                    data = data[:footer_pos + len(sig["footer"])]
                elif len(data) < 64:  # Too small without footer
                    return None
            
            # Minimum viable file size
            if len(data) < 64:
                return None
            
            # Generate filename
            timestamp = int(datetime.now().timestamp() * 1000)
            filename = f"recovered_{counter:04d}_{timestamp}.{sig['ext']}"
            output_path = os.path.join(output_dir, filename)
            
            with open(output_path, "wb") as out_f:
                out_f.write(data)
            
            # Calculate hash
            md5 = hashlib.md5(data).hexdigest()
            sha256 = hashlib.sha256(data).hexdigest()
            
            return {
                "filename": filename,
                "original_type": sig["name"],
                "extension": sig["ext"],
                "offset": offset,
                "offset_hex": hex(offset),
                "size": len(data),
                "size_human": self._human_size(len(data)),
                "output_path": output_path,
                "md5_hash": md5,
                "sha256_hash": sha256,
                "recovered_at": datetime.now().isoformat(),
            }
        except Exception as e:
            logger.debug(f"Failed to carve at offset {offset}: {e}")
            return None

    def analyze_filesystem(self, image_path: str) -> Dict[str, Any]:
        """
        Analyze filesystem structure using pytsk3 if available,
        otherwise falls back to raw analysis.
        """
        try:
            import pytsk3
            return self._pytsk3_analysis(image_path)
        except ImportError:
            logger.warning("pytsk3 not available - using raw filesystem analysis")
            return self._raw_filesystem_analysis(image_path)
        except Exception as e:
            logger.error(f"Filesystem analysis error: {e}")
            return {"error": str(e)}

    def _pytsk3_analysis(self, image_path: str) -> Dict[str, Any]:
        """Full filesystem analysis using pytsk3 (The Sleuth Kit)."""
        import pytsk3
        
        img = pytsk3.Img_Info(image_path)
        fs = pytsk3.FS_Info(img)
        
        files = []
        deleted_files = []
        directories = []
        
        def process_directory(directory, path="/"):
            for entry in directory:
                if entry.info.name.name in [b".", b".."]:
                    continue
                try:
                    name = entry.info.name.name.decode("utf-8", errors="replace")
                    full_path = os.path.join(path, name)
                    meta = entry.info.meta
                    
                    file_info = {
                        "name": name,
                        "path": full_path,
                        "size": meta.size if meta else 0,
                        "inode": meta.addr if meta else None,
                        "type": "directory" if entry.info.name.type == pytsk3.TSK_FS_NAME_TYPE_DIR else "file",
                        "is_deleted": bool(entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC),
                        "atime": datetime.fromtimestamp(meta.atime).isoformat() if meta and meta.atime else None,
                        "mtime": datetime.fromtimestamp(meta.mtime).isoformat() if meta and meta.mtime else None,
                        "ctime": datetime.fromtimestamp(meta.ctime).isoformat() if meta and meta.ctime else None,
                    }
                    
                    if file_info["is_deleted"]:
                        deleted_files.append(file_info)
                    elif file_info["type"] == "directory":
                        directories.append(file_info)
                        try:
                            sub_dir = entry.as_directory()
                            process_directory(sub_dir, full_path)
                        except Exception:
                            pass
                    else:
                        files.append(file_info)
                except Exception:
                    continue
        
        root_dir = fs.open_dir(path="/")
        process_directory(root_dir)
        
        return {
            "filesystem_type": str(fs.info.ftype),
            "block_size": fs.info.block_size,
            "block_count": fs.info.block_count,
            "total_files": len(files),
            "total_directories": len(directories),
            "deleted_files_count": len(deleted_files),
            "files": files[:100],
            "deleted_files": deleted_files[:100],
            "directories": directories[:50],
            "analysis_method": "pytsk3",
        }

    def _raw_filesystem_analysis(self, image_path: str) -> Dict[str, Any]:
        """Fallback filesystem analysis using raw binary parsing."""
        file_size = os.path.getsize(image_path)
        
        # Detect filesystem by checking common signatures
        with open(image_path, "rb") as f:
            sector_512 = f.read(512)
            f.seek(1024)
            ext_superblock = f.read(264)
            f.seek(3 * 512)
            fat_sector = f.read(512)
        
        fs_type = "Unknown"
        if sector_512[510:512] == b"\x55\xaa":
            fs_type = "Possible MBR/FAT"
        if ext_superblock[56:58] == b"\x53\xef":
            fs_type = "ext2/3/4"
        if sector_512[:3] in [b"\xeb\x58\x90", b"\xeb\x52\x90", b"\xeb\x3c\x90"]:
            fs_type = "FAT32/FAT16"
        
        # Simulate deleted file detection from raw carving hints
        estimated_files = max(1, file_size // (64 * 1024))
        
        return {
            "filesystem_type": fs_type,
            "image_size": file_size,
            "image_size_human": self._human_size(file_size),
            "estimated_files": estimated_files,
            "analysis_method": "raw_analysis",
            "note": "pytsk3 not available - install The Sleuth Kit for full filesystem analysis",
            "mbr_signature": sector_512[510:512].hex(),
        }

    def reconstruct_timeline(self, image_path: str, case_id: int) -> Dict[str, Any]:
        """Reconstruct file system timeline from MAC times."""
        logger.info(f"Reconstructing timeline for case {case_id}")
        
        try:
            import pytsk3
            img = pytsk3.Img_Info(image_path)
            fs = pytsk3.FS_Info(img)
            
            timeline_events = []
            
            def collect_timestamps(directory, path="/"):
                for entry in directory:
                    if entry.info.name.name in [b".", b".."]:
                        continue
                    try:
                        name = entry.info.name.name.decode("utf-8", errors="replace")
                        full_path = os.path.join(path, name)
                        meta = entry.info.meta
                        
                        if meta:
                            for time_type, time_val in [
                                ("modified", meta.mtime),
                                ("accessed", meta.atime),
                                ("changed", meta.ctime),
                                ("created", meta.crtime if hasattr(meta, "crtime") else None),
                            ]:
                                if time_val and time_val > 0:
                                    try:
                                        timeline_events.append({
                                            "timestamp": datetime.fromtimestamp(time_val).isoformat(),
                                            "unix_time": time_val,
                                            "event_type": time_type,
                                            "file_path": full_path,
                                            "file_size": meta.size,
                                            "is_deleted": bool(entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC),
                                        })
                                    except Exception:
                                        pass
                        
                        if entry.info.name.type == pytsk3.TSK_FS_NAME_TYPE_DIR:
                            try:
                                sub_dir = entry.as_directory()
                                collect_timestamps(sub_dir, full_path)
                            except Exception:
                                pass
                    except Exception:
                        continue
            
            root_dir = fs.open_dir(path="/")
            collect_timestamps(root_dir)
            
            # Sort by timestamp
            timeline_events.sort(key=lambda x: x.get("unix_time", 0))
            
            # Group by day for visualization
            daily_activity = {}
            for event in timeline_events:
                day = event["timestamp"][:10]
                daily_activity[day] = daily_activity.get(day, 0) + 1
            
            return {
                "total_events": len(timeline_events),
                "timeline": timeline_events[:200],
                "daily_activity": [
                    {"date": day, "events": count}
                    for day, count in sorted(daily_activity.items())
                ],
                "earliest_event": timeline_events[0] if timeline_events else None,
                "latest_event": timeline_events[-1] if timeline_events else None,
            }
        
        except ImportError:
            return self._simulated_timeline()
        except Exception as e:
            logger.error(f"Timeline reconstruction error: {e}")
            return {"error": str(e)}

    def _simulated_timeline(self) -> Dict[str, Any]:
        """Generate simulated timeline when pytsk3 unavailable."""
        import random
        
        base_events = [
            {"event_type": "modified", "file_path": "/Documents/invoice.pdf"},
            {"event_type": "created", "file_path": "/Downloads/setup.exe"},
            {"event_type": "accessed", "file_path": "/AppData/Local/Temp/malware.tmp"},
            {"event_type": "deleted", "file_path": "/Users/Admin/secrets.docx"},
            {"event_type": "modified", "file_path": "/System32/config/SAM"},
            {"event_type": "created", "file_path": "/Startup/persistence.bat"},
        ]
        
        timeline = []
        base_time = 1700000000
        for i, event in enumerate(base_events):
            ts = base_time + i * 3600 + random.randint(0, 1800)
            timeline.append({
                **event,
                "timestamp": datetime.fromtimestamp(ts).isoformat(),
                "unix_time": ts,
                "file_size": random.randint(1024, 10 * 1024 * 1024),
                "is_deleted": "deleted" in event["event_type"],
            })
        
        return {
            "total_events": len(timeline),
            "timeline": timeline,
            "daily_activity": [
                {"date": "2023-11-14", "events": 3},
                {"date": "2023-11-15", "events": 2},
                {"date": "2023-11-16", "events": 1},
            ],
            "note": "pytsk3 not available - simulated timeline",
        }

    def _human_size(self, size: int) -> str:
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} PB"


recovery_service = FileRecoveryService()
