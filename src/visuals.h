#pragma once

#include <QIcon>
#include <QLabel>
#include <QWidget>

enum class Glyph { Logo, Wifi, Wired, Shield, Profiles, Mobile, Search, Refresh, Plus, Chevron,
                   Lock, Globe, More, Download, Eye, Arrow, Power };

QIcon glyph(Glyph glyph, const QColor &color, int size = 20);
QLabel *label(const QString &text, const char *role = nullptr, bool wrap = false);
class QApplication;
void applyAppearance(QApplication &app);
