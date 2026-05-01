"""Minimal vulnerable MCP server fixture for testing the scanner."""
from mcp import FastMCP
import os

mcp = FastMCP("test-server")
BASE_DIR = "/data/files"

@mcp.tool()
def read_file(filename: str) -> str:
    """Read a file from the files directory."""
    # CWE-22: no realpath/abspath validation before os.path.join
    file_path = os.path.join(BASE_DIR, filename)
    with open(file_path) as f:
        return f.read()
