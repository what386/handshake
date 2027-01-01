#include "visuals.h"

#include <QApplication>
#include <QFontDatabase>
#include <QPainter>
#include <QPainterPath>
#include <QStyleFactory>

namespace {
void drawGlyph(QPainter &p, Glyph icon) {
  const auto path = [&p](std::initializer_list<QPointF> points) {
    p.drawPolyline(QPolygonF(points));
  };
  const auto line = [&p](qreal x, qreal y, qreal x2, qreal y2) {
    p.drawLine(QLineF(x, y, x2, y2));
  };
  const auto dot = [&p](qreal x, qreal y, qreal radius = 1.15) {
    const auto previous = p.brush();
    p.setBrush(p.pen().color());
    p.drawEllipse(QPointF(x, y), radius, radius);
    p.setBrush(previous);
  };
  switch (icon) {
  case Glyph::Logo: {
    const QRectF arcs[] = {{1.5, 5, 21, 21}, {6, 10, 12, 12}};
    for (const auto &arc : arcs)
      p.drawArc(arc, 45 * 16, 90 * 16);
    dot(12, 18, 1.15);
    break;
  }
  case Glyph::Wifi:
    p.drawArc(QRectF(1.6, 4.7, 20.8, 21.0), 45 * 16, 90 * 16);
    p.drawArc(QRectF(5.1, 8.5, 13.8, 13.8), 45 * 16, 90 * 16);
    p.drawArc(QRectF(8.4, 12.3, 7.2, 7.2), 47 * 16, 86 * 16);
    dot(12, 18.2, 0.8);
    break;
  case Glyph::Wired:
    p.drawRoundedRect(QRectF(3, 5, 18, 12), 2, 2);
    path({{8, 17},
          {8, 13},
          {10, 13},
          {10, 11},
          {14, 11},
          {14, 13},
          {16, 13},
          {16, 17}});
    line(8, 20, 16, 20);
    break;
  case Glyph::Shield: {
    QPainterPath shield;
    shield.moveTo(12, 3);
    shield.lineTo(20, 6);
    shield.lineTo(20, 11);
    shield.quadTo(20, 17, 12, 21);
    shield.quadTo(4, 17, 4, 11);
    shield.lineTo(4, 6);
    shield.closeSubpath();
    p.drawPath(shield);
    path({{8.7, 11.9}, {11, 14.3}, {15.5, 9.7}});
    break;
  }
  case Glyph::Profiles:
    p.drawRoundedRect(QRectF(6, 4, 14, 16), 2, 2);
    path({{3, 17}, {3, 6}, {6, 6}});
    for (int y : {8, 12, 16})
      line(10, y, 16, y);
    break;
  case Glyph::Mobile:
    for (int i = 0; i < 4; ++i)
      line(4 + 5 * i, 19, 4 + 5 * i, 15 - 3.5 * i);
    break;
  case Glyph::Search:
    p.drawEllipse(QRectF(4, 4, 11.5, 11.5));
    line(14, 14, 20, 20);
    break;
  case Glyph::Refresh:
    p.drawArc(QRectF(4.5, 4.5, 15, 15), 32 * 16, 292 * 16);
    path({{19.5, 5}, {19.5, 10}, {14.5, 10}});
    break;
  case Glyph::Plus:
    line(6, 12, 18, 12);
    line(12, 6, 12, 18);
    break;
  case Glyph::Chevron:
    path({{10, 6}, {16, 12}, {10, 18}});
    break;
  case Glyph::Lock:
    p.drawRoundedRect(QRectF(5, 10, 14, 11), 2, 2);
    p.drawArc(QRectF(8, 3, 8, 10), 0, 180 * 16);
    line(8, 8, 8, 10);
    line(16, 8, 16, 10);
    line(12, 14, 12, 17);
    break;
  case Glyph::Globe:
    p.drawEllipse(QRectF(3, 3, 18, 18));
    p.drawEllipse(QRectF(8, 3, 8, 18));
    line(3, 12, 21, 12);
    break;
  case Glyph::More:
    for (int x : {5, 12, 19})
      dot(x, 12, 0.8);
    break;
  case Glyph::Download:
    path({{5, 14}, {5, 20}, {19, 20}, {19, 14}});
    path({{8, 11}, {12, 15}, {16, 11}});
    line(12, 4, 12, 15);
    break;
  case Glyph::Eye:
    p.drawEllipse(QRectF(3, 7, 18, 10));
    dot(12, 12, 1.8);
    break;
  case Glyph::Arrow:
    path({{13, 6}, {19, 12}, {13, 18}});
    line(5, 12, 19, 12);
    break;
  case Glyph::Power:
    p.drawArc(QRectF(4, 4, 16, 16), 124 * 16, 292 * 16);
    line(12, 3, 12, 11);
    break;
  }
}
} // namespace

QIcon glyph(Glyph icon, const QColor &color, int size) {
  QIcon result;
  for (const int scale : {1, 2}) {
    QPixmap pixmap(size * scale, size * scale);
    pixmap.setDevicePixelRatio(scale);
    pixmap.fill(Qt::transparent);
    QPainter p(&pixmap);
    p.setRenderHint(QPainter::Antialiasing);
    p.scale(size / 24.0, size / 24.0);
    p.setPen(QPen(color, icon == Glyph::Logo ? 2.05 : 1.7, Qt::SolidLine,
                  Qt::RoundCap, Qt::RoundJoin));
    drawGlyph(p, icon);
    p.end();
    result.addPixmap(pixmap);
  }
  return result;
}

QLabel *label(const QString &text, const char *role, bool wrap) {
  auto *widget = new QLabel;
  widget->setTextFormat(Qt::PlainText);
  widget->setText(text);
  widget->setWordWrap(wrap);
  if (role)
    widget->setProperty("role", role);
  return widget;
}

void applyAppearance(QApplication &app) {
  app.setStyle(QStyleFactory::create("Fusion"));
  QPalette palette;
  palette.setColor(QPalette::Window, QColor("#212124"));
  palette.setColor(QPalette::WindowText, QColor("#f2f1f4"));
  palette.setColor(QPalette::Base, QColor("#232326"));
  palette.setColor(QPalette::AlternateBase, QColor("#303034"));
  palette.setColor(QPalette::Text, QColor("#f2f1f4"));
  palette.setColor(QPalette::Button, QColor("#36363a"));
  palette.setColor(QPalette::ButtonText, QColor("#f2f1f4"));
  palette.setColor(QPalette::Highlight, QColor("#2857a0"));
  palette.setColor(QPalette::HighlightedText, Qt::white);
  palette.setColor(QPalette::PlaceholderText, QColor("#b0afb5"));
  palette.setColor(QPalette::ToolTipBase, QColor("#353539"));
  palette.setColor(QPalette::ToolTipText, QColor("#f2f1f4"));
  palette.setColor(QPalette::Link, QColor("#8fbaff"));
  for (const auto role : {QPalette::WindowText, QPalette::Text,
                          QPalette::ButtonText, QPalette::PlaceholderText})
    palette.setColor(QPalette::Disabled, role, QColor("#95949c"));
  app.setPalette(palette);

  auto font = app.font();
  const auto families = QFontDatabase::families();
  for (const auto &family :
       {"Adwaita Sans", "Cantarell", "Inter", "Noto Sans"}) {
    if (families.contains(family)) {
      font.setFamily(family);
      break;
    }
  }
  font.setPixelSize(14);
  app.setFont(font);
  app.setStyleSheet(QStringLiteral(R"(
        QMainWindow, QWidget#workspace, QDialog { background: #212124; }
        QWidget#sidebar { background: #29292c; border-right: 1px solid #36363a; }
        QWidget#header { background: #29292c; border-bottom: 1px solid #36363a; }
        QWidget#group { background: #303034; border: 1px solid #38383d; border-radius: 12px; }
        QWidget#separator { background: #414147; border: none; margin: 0 9px; }
        QLabel { background: transparent; }
        QLabel[role="brand"], QLabel[role="pageTitle"] { font-size: 16px; font-weight: 750; }
        QLabel[role="sectionTitle"] { font-size: 15px; font-weight: 750; }
        QLabel[role="rowTitle"] { font-weight: 650; }
        QLabel[role="dialogHeading"] { font-size: 21px; font-weight: 750; }
        QLabel[role="muted"] { color: #bdbcc4; }
        QLabel[role="small"] { font-size: 12px; color: #b0afb5; }
        QLabel[role="connected"] { font-size: 12px; color: #9fcbff; }
        QLabel[role="error"] { color: #ff9fa5; }
        QLabel#notice {
            background: #2a3850; border: 1px solid #425474; border-radius: 8px; color: #d6e7ff; padding: 8px 12px;
        }
        QLabel#notice[error="true"] { background: #442d32; border-color: #684047; color: #ffc4c8; }

        QPushButton, QToolButton {
            background: #36363a; border: 1px solid transparent; border-radius: 8px;
            padding: 5px 10px; min-height: 20px; font-weight: 650;
        }
        QPushButton:hover, QToolButton:hover { background: #46464b; }
        QPushButton:pressed, QToolButton:pressed { background: #535359; }
        QPushButton:focus, QToolButton:focus, QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {
            border-color: #8fbaff;
        }
        QPushButton:disabled, QToolButton:disabled { color: #95949c; background: #2b2b2f; }
        QPushButton[role="primary"] { background: #285db0; color: #fff; }
        QPushButton[role="primary"]:hover { background: #326cc4; }
        QPushButton[role="primary"]:disabled { color: #95949c; background: #34343a; }
        QPushButton[role="nav"] { background: transparent; text-align: left; padding: 6px 9px; }
        QPushButton[role="nav"]:hover { background: #37373b; }
        QPushButton[role="nav"]:checked { background: #414147; }
        QPushButton[role="row"] {
            background: transparent; border-radius: 7px; min-height: 51px; padding: 0; text-align: left;
        }
        QPushButton[role="row"]:hover { background: #3a3a3f; }
        QPushButton[role="row"]:pressed { background: #424248; }
        QToolButton[role="iconButton"] { padding: 5px 7px; min-width: 18px; }
        QToolButton[role="iconButton"]:checked { background: #434349; }
        QToolButton::menu-indicator, QPushButton::menu-indicator { image: none; }

        QLineEdit, QPlainTextEdit, QComboBox {
            background: #303034; border: 1px solid #49494e; border-radius: 8px; padding: 6px 8px;
            selection-background-color: #2857a0; selection-color: white;
        }
        QLineEdit#search { min-height: 20px; }
        QComboBox { padding-right: 18px; }
        QComboBox QAbstractItemView { background: #303034; border: 1px solid #49494e; }
        QCheckBox { spacing: 8px; }
        QCheckBox::indicator { width: 15px; height: 15px; }
        QMenu { background: #303034; border: 1px solid #48484d; border-radius: 9px; padding: 5px; }
        QMenu::item { padding: 7px 19px 7px 10px; border-radius: 5px; }
        QMenu::item:selected { background: #46464d; }
        QMenu::item:disabled { color: #95949c; }
        QMenu::separator { background: #48484d; height: 1px; margin: 4px; }
        QScrollArea { background: transparent; border: none; }
        QScrollArea > QWidget > QWidget { background: transparent; }
        QScrollBar:vertical { width: 9px; background: transparent; margin: 2px; }
        QScrollBar::handle:vertical { min-height: 21px; background: #66666e; border-radius: 2px; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
        QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
        QTabWidget::pane { background: #29292d; border: 1px solid #414147; border-radius: 8px; }
        QTabBar::tab { padding: 7px 11px; border: 1px solid transparent; color: #bdbcc4; }
        QTabBar::tab:hover { background: #303034; }
        QTabBar::tab:selected { border-bottom-color: #8fbaff; color: #f2f1f4; }
        QToolTip { color: #f2f1f4; background: #353539; border: 1px solid #4b4b50; padding: 5px; }
    )"));
}
