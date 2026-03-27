"""
ForensiX - File Analysis Service
Hashing, entropy calculation, YARA scanning, PE analysis, string extraction
"""
import hashlib
import math
import os
import re
import json
import struct
import logging
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


class FileAnalysisService:
    """Core file analysis engine."""

    def __init__(self):
        self.yara_rules = None
        self._load_yara_rules()

    def _load_yara_rules(self):
        """Attempt to load YARA rules if available."""
        try:
            import yara
            rules_dir = "./yara_rules"
            if os.path.exists(rules_dir):
                rule_files = {
                    f.stem: str(f) for f in Path(rules_dir).glob("*.yar")
                }
                if rule_files:
                    self.yara_rules = yara.compile(filepaths=rule_files)
                    logger.info(f"Loaded {len(rule_files)} YARA rule files")
        except ImportError:
            logger.warning("YARA not available - scanning disabled")
        except Exception as e:
            logger.error(f"Failed to load YARA rules: {e}")

    # ─── HASHING ────────────────────────────────────────────────────────────

    def calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate MD5, SHA1, SHA256, SHA512 hashes."""
        hashes = {
            "md5": hashlib.md5(),
            "sha1": hashlib.sha1(),
            "sha256": hashlib.sha256(),
            "sha512": hashlib.sha512(),
        }
        chunk_size = 8192
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(chunk_size):
                    for h in hashes.values():
                        h.update(chunk)
            return {name: h.hexdigest() for name, h in hashes.items()}
        except Exception as e:
            logger.error(f"Hash calculation error for {file_path}: {e}")
            raise

    # ─── ENTROPY ────────────────────────────────────────────────────────────

    def calculate_entropy(self, file_path: str) -> Dict[str, Any]:
        """Calculate Shannon entropy and detect encryption/packing."""
        try:
            with open(file_path, "rb") as f:
                data = f.read()

            if not data:
                return {"entropy": 0.0, "interpretation": "empty_file", "is_encrypted": False}

            # Calculate byte frequency
            byte_counts = [0] * 256
            for byte in data:
                byte_counts[byte] += 1

            # Shannon entropy
            entropy = 0.0
            data_len = len(data)
            for count in byte_counts:
                if count > 0:
                    prob = count / data_len
                    entropy -= prob * math.log2(prob)

            # Entropy interpretation
            is_encrypted = entropy > 7.5
            is_packed = 7.0 <= entropy <= 7.5
            is_compressed = 6.0 <= entropy < 7.0
            is_normal = entropy < 6.0

            if entropy > 7.8:
                interpretation = "likely_encrypted_or_random"
            elif entropy > 7.2:
                interpretation = "likely_compressed_or_packed"
            elif entropy > 6.0:
                interpretation = "moderately_compressed"
            elif entropy > 4.0:
                interpretation = "normal_text_or_binary"
            else:
                interpretation = "low_entropy_plaintext"

            # Block entropy analysis (detect suspicious sections)
            block_size = 256
            block_entropies = []
            for i in range(0, min(len(data), 10240), block_size):
                block = data[i:i + block_size]
                if len(block) >= 16:
                    bc = [0] * 256
                    for b in block:
                        bc[b] += 1
                    be = 0.0
                    for c in bc:
                        if c > 0:
                            p = c / len(block)
                            be -= p * math.log2(p)
                    block_entropies.append(round(be, 3))

            return {
                "entropy": round(entropy, 4),
                "interpretation": interpretation,
                "is_encrypted": is_encrypted,
                "is_packed": is_packed,
                "is_compressed": is_compressed,
                "file_size": data_len,
                "block_entropies": block_entropies[:20],
                "max_block_entropy": max(block_entropies) if block_entropies else 0,
                "min_block_entropy": min(block_entropies) if block_entropies else 0,
            }
        except Exception as e:
            logger.error(f"Entropy calculation error: {e}")
            raise

    # ─── YARA SCANNING ──────────────────────────────────────────────────────

    def yara_scan(self, file_path: str) -> Dict[str, Any]:
        """Scan file with YARA rules for malware signatures."""
        if not self.yara_rules:
            return self._simulate_yara_scan(file_path)

        try:
            import yara
            matches = self.yara_rules.match(file_path, timeout=60)
            results = []
            for match in matches:
                results.append({
                    "rule": match.rule,
                    "namespace": match.namespace,
                    "tags": list(match.tags),
                    "meta": dict(match.meta),
                    "strings": [
                        {
                            "offset": s.instances[0].offset if s.instances else 0,
                            "identifier": s.identifier,
                            "data": s.instances[0].matched_data[:50].hex() if s.instances else ""
                        }
                        for s in match.strings[:10]
                    ]
                })
            return {
                "matches_found": len(results) > 0,
                "match_count": len(results),
                "matches": results,
                "scan_time": datetime.now().isoformat(),
                "rules_applied": "all_loaded_rules",
            }
        except Exception as e:
            logger.error(f"YARA scan error: {e}")
            return {"error": str(e), "matches_found": False, "match_count": 0}

    def _simulate_yara_scan(self, file_path: str) -> Dict[str, Any]:
        """Simulated YARA scan using signature patterns when YARA unavailable."""
        suspicious_patterns = {
            "suspicious_powershell": [b"powershell", b"-EncodedCommand", b"IEX"],
            "base64_execution": [b"FromBase64String", b"Convert.FromBase64"],
            "registry_persistence": [b"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
            "process_injection": [b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"],
            "network_beaconing": [b"http://", b"https://", b"socket.connect"],
            "crypto_ransomware": [b"CryptoStream", b"AesManaged", b".encrypt("],
            "shellcode_patterns": [bytes([0x90, 0x90, 0x90, 0x90])],  # NOP sled
        }
        matches = []
        try:
            with open(file_path, "rb") as f:
                content = f.read(1024 * 1024)  # Read first 1MB
            
            for rule_name, patterns in suspicious_patterns.items():
                for pattern in patterns:
                    if pattern.lower() in content.lower():
                        matches.append({
                            "rule": rule_name,
                            "namespace": "custom_signatures",
                            "tags": ["suspicious"],
                            "meta": {"description": f"Pattern match: {pattern.decode('utf-8', errors='replace')}"},
                            "pattern": pattern.decode("utf-8", errors="replace")
                        })
                        break
        except Exception as e:
            logger.error(f"Pattern scan error: {e}")

        return {
            "matches_found": len(matches) > 0,
            "match_count": len(matches),
            "matches": matches,
            "scan_type": "signature_pattern",
            "note": "YARA not installed - using built-in signatures",
        }

    # ─── PE ANALYSIS ─────────────────────────────────────────────────────────

    def analyze_pe(self, file_path: str) -> Dict[str, Any]:
        """Analyze Windows PE (Portable Executable) files."""
        try:
            import pefile
            pe = pefile.PE(file_path)
            
            # DOS header
            is_dll = pe.is_dll()
            is_exe = pe.is_exe()
            
            # File header
            machine_type = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, "Unknown")
            timestamp = pe.FILE_HEADER.TimeDateStamp
            compile_time = datetime.fromtimestamp(timestamp).isoformat() if timestamp else None
            
            # Optional header
            entry_point = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            image_base = hex(pe.OPTIONAL_HEADER.ImageBase)
            subsystem = pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, "Unknown")
            
            # Sections
            sections = []
            for section in pe.sections:
                name = section.Name.decode("utf-8", errors="replace").strip("\x00")
                sections.append({
                    "name": name,
                    "virtual_address": hex(section.VirtualAddress),
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "characteristics": hex(section.Characteristics),
                    "entropy": round(section.get_entropy(), 4),
                    "is_executable": bool(section.Characteristics & 0x20000000),
                    "is_writable": bool(section.Characteristics & 0x80000000),
                })
            
            # Imports
            imports = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT[:20]:
                    dll_name = entry.dll.decode("utf-8", errors="replace")
                    funcs = [
                        imp.name.decode("utf-8", errors="replace") if imp.name else f"Ordinal_{imp.ordinal}"
                        for imp in entry.imports[:30]
                    ]
                    imports.append({"dll": dll_name, "functions": funcs, "count": len(entry.imports)})
            
            # Suspicious imports
            dangerous_imports = [
                "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
                "SetWindowsHookEx", "GetProcAddress", "LoadLibraryA", "WinExec",
                "ShellExecuteA", "InternetOpen", "URLDownloadToFile"
            ]
            found_dangerous = []
            for imp_entry in imports:
                for func in imp_entry["functions"]:
                    if any(d.lower() in func.lower() for d in dangerous_imports):
                        found_dangerous.append(func)
            
            # Exports
            exports = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:50]:
                    if exp.name:
                        exports.append(exp.name.decode("utf-8", errors="replace"))
            
            pe.close()
            
            return {
                "is_pe": True,
                "is_dll": is_dll,
                "is_exe": is_exe,
                "machine_type": str(machine_type),
                "compile_time": compile_time,
                "entry_point": entry_point,
                "image_base": image_base,
                "subsystem": str(subsystem),
                "sections": sections,
                "imports": imports[:10],
                "exports": exports[:30],
                "dangerous_imports": found_dangerous,
                "suspicious_indicators": len(found_dangerous) > 0,
                "high_entropy_sections": [s for s in sections if s["entropy"] > 7.0],
            }
        except ImportError:
            return self._basic_pe_check(file_path)
        except Exception as e:
            logger.error(f"PE analysis error: {e}")
            return {"is_pe": False, "error": str(e)}

    def _basic_pe_check(self, file_path: str) -> Dict[str, Any]:
        """Basic PE detection without pefile library."""
        try:
            with open(file_path, "rb") as f:
                magic = f.read(2)
                is_pe = magic == b"MZ"
                if is_pe:
                    f.seek(60)
                    pe_offset = struct.unpack("<I", f.read(4))[0]
                    f.seek(pe_offset)
                    pe_magic = f.read(4)
                    is_valid_pe = pe_magic == b"PE\x00\x00"
                    return {
                        "is_pe": is_valid_pe,
                        "magic": magic.hex(),
                        "note": "pefile library not installed - basic detection only"
                    }
            return {"is_pe": False}
        except Exception:
            return {"is_pe": False}

    # ─── STRING EXTRACTION ───────────────────────────────────────────────────

    def extract_strings(self, file_path: str, min_length: int = 4) -> Dict[str, Any]:
        """Extract printable strings from binary files."""
        try:
            strings = []
            urls = []
            ips = []
            emails = []
            registry_keys = []
            file_paths_found = []

            # Regex patterns
            url_pattern = re.compile(rb'https?://[^\s\x00-\x1f]{10,200}')
            ip_pattern = re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}\b')
            email_pattern = re.compile(rb'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
            registry_pattern = re.compile(rb'HK(?:EY_)?(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)[\\][^\x00-\x1f]{5,200}', re.IGNORECASE)
            path_pattern = re.compile(rb'(?:[A-Za-z]:\\|/(?:etc|usr|var|home|tmp|proc))[^\x00-\x1f]{3,200}')

            chunk_size = 65536
            string_re = re.compile(rb'[\x20-\x7e]{' + str(min_length).encode() + rb',}')

            with open(file_path, "rb") as f:
                while chunk := f.read(chunk_size):
                    found_strings = string_re.findall(chunk)
                    for s in found_strings[:100]:
                        decoded = s.decode("utf-8", errors="replace")
                        strings.append(decoded)

                    urls.extend([u.decode("utf-8", errors="replace") for u in url_pattern.findall(chunk)])
                    ips.extend([ip.decode("utf-8") for ip in ip_pattern.findall(chunk)])
                    emails.extend([e.decode("utf-8", errors="replace") for e in email_pattern.findall(chunk)])
                    registry_keys.extend([r.decode("utf-8", errors="replace") for r in registry_pattern.findall(chunk)])
                    file_paths_found.extend([p.decode("utf-8", errors="replace") for p in path_pattern.findall(chunk)])

            # Deduplicate
            return {
                "total_strings": len(strings),
                "strings_sample": strings[:50],
                "urls": list(set(urls))[:20],
                "ip_addresses": list(set(ips))[:20],
                "emails": list(set(emails))[:20],
                "registry_keys": list(set(registry_keys))[:20],
                "file_paths": list(set(file_paths_found))[:20],
                "ioc_count": len(urls) + len(ips) + len(emails),
            }
        except Exception as e:
            logger.error(f"String extraction error: {e}")
            return {"error": str(e), "total_strings": 0}

    # ─── COMPREHENSIVE ANALYSIS ──────────────────────────────────────────────

    def full_analysis(self, file_path: str) -> Dict[str, Any]:
        """Run complete analysis pipeline on a file."""
        logger.info(f"Starting full analysis: {file_path}")
        results = {"file_path": file_path, "analysis_time": datetime.now().isoformat()}

        try:
            results["hashes"] = self.calculate_hashes(file_path)
        except Exception as e:
            results["hashes"] = {"error": str(e)}

        try:
            results["entropy"] = self.calculate_entropy(file_path)
        except Exception as e:
            results["entropy"] = {"error": str(e)}

        try:
            results["yara"] = self.yara_scan(file_path)
        except Exception as e:
            results["yara"] = {"error": str(e)}

        try:
            results["pe_analysis"] = self.analyze_pe(file_path)
        except Exception as e:
            results["pe_analysis"] = {"error": str(e)}

        try:
            results["strings"] = self.extract_strings(file_path)
        except Exception as e:
            results["strings"] = {"error": str(e)}

        # Calculate overall threat score
        threat_score = 0
        entropy_val = results.get("entropy", {}).get("entropy", 0)
        if entropy_val > 7.5:
            threat_score += 30
        if results.get("yara", {}).get("matches_found"):
            threat_score += 40
        pe_data = results.get("pe_analysis", {})
        if pe_data.get("dangerous_imports"):
            threat_score += 20
        if pe_data.get("high_entropy_sections"):
            threat_score += 10

        results["threat_score"] = min(threat_score, 100)
        results["is_suspicious"] = threat_score > 30
        logger.info(f"Analysis complete. Threat score: {threat_score}")
        return results


file_analysis_service = FileAnalysisService()
