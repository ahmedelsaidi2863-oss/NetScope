import sys

from app.core.logger import logger


def main():
    # CLI mode if subcommand or --cli flag is passed; otherwise launch PySide6 GUI.
    if len(sys.argv) > 1:
        args = [arg for arg in sys.argv[1:] if arg != "--cli"]
        if args:
            from app.cli import run_cli

            sys.exit(run_cli(args))

    from PySide6.QtWidgets import QApplication
    from app.ui.main_window import MainWindow

    qt_app = QApplication(sys.argv)
    qt_app.setApplicationName("NetScope")

    window = MainWindow()
    window.show()

    logger.info("NetScope GUI application started")
    exit_code = qt_app.exec()
    logger.info("NetScope GUI application stopped")
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
