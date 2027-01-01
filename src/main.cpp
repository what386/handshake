#include "visuals.h"
#include "window.h"

#include <QApplication>
#include <QCommandLineParser>

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    app.setApplicationName("handshake");
    app.setApplicationVersion("1.0");
    app.setDesktopFileName("io.github.handshake");

    QCommandLineParser parser;
    parser.setApplicationDescription("A desktop frontend for NetworkManager");
    parser.addHelpOption();
    parser.addVersionOption();
    parser.process(app);

    applyAppearance(app);

    Window window;
    window.show();
    return app.exec();
}
