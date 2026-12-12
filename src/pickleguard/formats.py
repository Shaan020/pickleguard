"""
Format Detection Module

Handles identification of pickle-based formats via magic bytes and extraction
from container formats (.pt, .pth, .joblib are zip files containing pickles).
"""

import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional


# Magic bytes for common formats
MAGIC_BYTES = {
    # Pickle protocols
    b'\x80\x00': 'pickle_protocol_0',
    b'\x80\x01': 'pickle_protocol_1',
    b'\x80\x02': 'pickle_protocol_2',
    b'\x80\x03': 'pickle_protocol_3',
    b'\x80\x04': 'pickle_protocol_4',
    b'\x80\x05': 'pickle_protocol_5',
    # Legacy pickle (protocol 0 text-based often starts with '(')
    b'(': 'pickle_protocol_0_text',
    # PyTorch model files (.pt, .pth) - zip archives containing pickles
    b'PK\x03\x04': 'zip_archive',  # Standard ZIP
    b'PK\x05\x06': 'zip_archive',  # Empty ZIP
    b'PK\x07\x08': 'zip_archive',  # Spanned ZIP
    # Joblib - also zip-based
    # Safetensors - different magic
    b'safe': 'safetensors',  # Safetensors starts with "safe" (actually 8-byte header size + "safe")
    # NumPy .npy format
    b'\x93NUMPY': 'numpy_npy',
    # NumPy .npz format (zip)
}


@dataclass
class FormatInfo:
    """Information about a detected file format."""
    format_type: str  # e.g., 'pickle', 'zip_pickle', 'safetensors', 'numpy'
    protocol: Optional[int] = None  # Pickle protocol version (0-5)
    is_pickle: bool = False
    is_zip: bool = False
    pickle_paths: tuple[str, ...] = ()  # Paths to pickle files inside zip
    error: Optional[str] = None


class FormatDetector:
    """
    Detects file format by reading magic bytes and extracting pickle streams
    from container formats (zip-based .pt, .pth, .joblib).
    """

    # Pickle protocol byte -> protocol version
    PICKLE_PROTOCOL_MAP = {
        b'\x80\x00': 0,
        b'\x80\x01': 1,
        b'\x80\x02': 2,
        b'\x80\x03': 3,
        b'\x80\x04': 4,
        b'\x80\x05': 5,
    }

    # Extensions that are zip containers with pickles inside
    ZIP_CONTAINER_EXTS = {'.pt', '.pth', '.joblib', '.pkl.zip'}

    def __init__(self, max_header_read: int = 8192):
        """
        Args:
            max_header_read: Maximum bytes to read for magic byte detection.
        """
        self.max_header_read = max_header_read

    def detect(self, file_path: str | Path) -> FormatInfo:
        """
        Detect format from file path.

        Args:
            file_path: Path to the file to analyze.

        Returns:
            FormatInfo with detection results.
        """
        path = Path(file_path)
        if not path.exists():
            return FormatInfo(format_type='unknown', error=f'File not found: {path}')

        # Read header bytes for magic detection
        with open(path, 'rb') as f:
            header = f.read(self.max_header_read)

        return self.detect_from_bytes(header, path.suffix.lower())

    def detect_from_bytes(self, data: bytes, extension: str = '') -> FormatInfo:
        """
        Detect format from raw bytes and optional extension hint.

        Args:
            data: File header bytes.
            extension: File extension (e.g., '.pt', '.pkl').

        Returns:
            FormatInfo with detection results.
        """
        if not data:
            return FormatInfo(format_type='empty', error='Empty file')

        # Check for pickle protocol magic bytes
        for magic, proto in self.PICKLE_PROTOCOL_MAP.items():
            if data.startswith(magic):
                return FormatInfo(
                    format_type='pickle',
                    protocol=proto,
                    is_pickle=True,
                    is_zip=False,
                )

        # Check for legacy protocol 0 (text-based, starts with '(')
        if data.startswith(b'('):
            return FormatInfo(
                format_type='pickle',
                protocol=0,
                is_pickle=True,
                is_zip=False,
            )

        # Check for ZIP-based containers (.pt, .pth, .joblib)
        if data.startswith(b'PK\x03\x04') or data.startswith(b'PK\x05\x06') or data.startswith(b'PK\x07\x08'):
            if extension in self.ZIP_CONTAINER_EXTS:
                return self._analyze_zip_container(data, extension)
            return FormatInfo(
                format_type='zip_archive',
                is_zip=True,
                is_pickle=False,
            )

        # Check for safetensors (header: 8-byte size + JSON starting with 'safe')
        if len(data) >= 8:
            header_size = int.from_bytes(data[:8], 'little')
            if len(data) >= 8 + header_size:
                header_json = data[8:8 + header_size]
                if header_json.startswith(b'{') and b'safe' in header_json[:20]:
                    return FormatInfo(
                        format_type='safetensors',
                        is_pickle=False,
                        is_zip=False,
                    )

        # Check for NumPy .npy
        if data.startswith(b'\x93NUMPY'):
            return FormatInfo(
                format_type='numpy_npy',
                is_pickle=False,
                is_zip=False,
            )

        # Check for NumPy .npz (zip)
        if extension == '.npz' and (data.startswith(b'PK\x03\x04') or data.startswith(b'PK\x05\x06')):
            return FormatInfo(
                format_type='numpy_npz',
                is_zip=True,
                is_pickle=False,
            )

        return FormatInfo(
            format_type='unknown',
            error=f'Unknown format (extension: {extension}, header: {data[:16]!r})',
        )

    def _analyze_zip_container(self, data: bytes, extension: str) -> FormatInfo:
        """
        Analyze a ZIP container to find pickle files inside.

        For .pt/.pth files, the pickle is typically at 'data.pkl' or similar.
        For .joblib, it's typically at 'data.pkl' or numbered files.
        """
        import io

        pickle_paths = []
        try:
            with zipfile.ZipFile(io.BytesIO(data), 'r') as zf:
                for name in zf.namelist():
                    # Look for pickle files inside the zip
                    if name.endswith(('.pkl', '.pickle')) or name == 'data' or name.startswith('data/'):
                        pickle_paths.append(name)
        except zipfile.BadZipFile:
            return FormatInfo(
                format_type='zip_archive',
                is_zip=True,
                error='Invalid ZIP file',
            )

        return FormatInfo(
            format_type='zip_pickle',
            is_zip=True,
            is_pickle=bool(pickle_paths),
            pickle_paths=tuple(pickle_paths),
        )

    def extract_pickle_stream(self, file_path: str | Path) -> tuple[bytes, FormatInfo]:
        """
        Extract the raw pickle bytes from a file.

        For plain .pkl files, returns the file content directly.
        For .pt/.pth/.joblib, extracts the pickle from the ZIP.

        Returns:
            Tuple of (pickle_bytes, FormatInfo)
        """
        path = Path(file_path)
        info = self.detect(path)

        if info.format_type == 'pickle':
            with open(path, 'rb') as f:
                return f.read(), info

        if info.format_type == 'zip_pickle' and info.pickle_paths:
            import io
            with open(path, 'rb') as f:
                zip_data = f.read()
            with zipfile.ZipFile(io.BytesIO(zip_data), 'r') as zf:
                # Use the first pickle file found
                pickle_name = info.pickle_paths[0]
                return zf.read(pickle_name), info

        return b'', info


def detect_format(file_path: str | Path) -> FormatInfo:
    """Convenience function for quick format detection."""
    detector = FormatDetector()
    return detector.detect(file_path)


def extract_pickle(file_path: str | Path) -> tuple[bytes, FormatInfo]:
    """Convenience function for quick pickle extraction."""
    detector = FormatDetector()
    return detector.extract_pickle_stream(file_path)