"""Entry point for the Unified CVE demo pipeline."""

from core.pipeline import run_pipeline


def main() -> None:
    run_pipeline()


if __name__ == "__main__":
    main()

