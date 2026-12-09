"""PyInstaller entry point; enrollment bytes are appended only on download."""
from azee_agent.windows_launcher import main

if __name__ == "__main__":
    raise SystemExit(main())
