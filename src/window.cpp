#include "window.h"
#include "editor.h"
#include "visuals.h"

#include <QApplication>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QSignalBlocker>
#include <QStyle>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>
#include <optional>

namespace {
const QColor blue("#8fbaff");
const QColor muted("#b0afb5");
const QColor foreground("#f2f1f4");

Glyph entryIcon(Kind kind) {
  switch (kind) {
  case Kind::Wifi:
    return Glyph::Wifi;
  case Kind::Ethernet:
    return Glyph::Wired;
  case Kind::Vpn:
    return Glyph::Shield;
  case Kind::Mobile:
    return Glyph::Mobile;
  case Kind::Other:
    return Glyph::Globe;
  }
  return Glyph::Globe;
}

QWidget *box(const char *name) {
  auto *widget = new QWidget;
  widget->setObjectName(name);
  widget->setAttribute(Qt::WA_StyledBackground);
  return widget;
}

QLabel *icon(Glyph shape, const QColor &color, int size) {
  auto *widget = new QLabel;
  widget->setFixedSize(size, size);
  widget->setPixmap(
      glyph(shape, color, size)
          .pixmap(QSize(size, size), widget->devicePixelRatioF()));
  return widget;
}

QPushButton *button(const QString &text, Glyph shape) {
  auto *widget = new QPushButton(text);
  widget->setIcon(glyph(shape, foreground, 17));
  widget->setIconSize(QSize(17, 17));
  widget->setCursor(Qt::PointingHandCursor);
  return widget;
}

QWidget *separator() {
  auto *widget = box("separator");
  widget->setFixedHeight(1);
  return widget;
}

void clearLayout(QLayout *layout) {
  while (auto *item = layout->takeAt(0)) {
    if (auto *widget = item->widget()) {
      widget->hide();
      widget->deleteLater();
    }
    if (auto *child = item->layout())
      clearLayout(child);
    delete item;
  }
}

QString connectionStatus(const Entry &entry, const NetworkState &state) {
  if (entry.connecting)
    return "Connecting…";
  if (!entry.active)
    return entry.description;

  const auto primary =
      std::ranges::find(state.active, state.primaryKey, &Entry::key);
  if (primary != state.active.end() &&
      primary->activePath == entry.activePath) {
    if (state.connectivity == NM_CONNECTIVITY_PORTAL)
      return "Sign-in required";
    if (state.connectivity == NM_CONNECTIVITY_LIMITED)
      return "Limited connectivity";
  }
  return "Connected";
}

class RowLabel : public QLabel {
public:
  RowLabel(QString text, const char *role) : text_(std::move(text)) {
    setTextFormat(Qt::PlainText);
    setProperty("role", role);
    setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    setText(text_);
  }

protected:
  void resizeEvent(QResizeEvent *event) override {
    QLabel::resizeEvent(event);
    setText(fontMetrics().elidedText(text_, Qt::ElideRight,
                                     contentsRect().width()));
  }

private:
  QString text_;
};

QStringList signature(const Entry &entry) {
  QStringList result = {entry.key,
                        entry.name,
                        entry.description,
                        entry.uuid,
                        entry.device,
                        entry.accessPoint,
                        entry.activePath,
                        entry.interfaceName,
                        QString::number(int(entry.kind)),
                        QString::number(int(entry.security)),
                        QString::number(entry.signal),
                        QString::number(entry.active),
                        QString::number(entry.connecting),
                        QString::number(entry.available),
                        QString::number(entry.profile)};
  for (const auto &detail : entry.details)
    result.append({detail.first, detail.second});
  return result;
}

class Toggle : public QAbstractButton {
public:
  explicit Toggle(const QString &name) {
    setCheckable(true);
    setFixedSize(42, 24);
    setFocusPolicy(Qt::StrongFocus);
    setCursor(Qt::PointingHandCursor);
    setAccessibleName(name);
    setToolTip(name);
  }

protected:
  void paintEvent(QPaintEvent *) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QRectF track(1, 1, width() - 2, height() - 2);
    QColor fill = isChecked() ? QColor("#3979d4") : QColor("#555459");
    if (!isEnabled())
      fill = QColor("#3c3b40");
    p.setPen(hasFocus() ? QPen(blue, 1.5) : Qt::NoPen);
    p.setBrush(fill);
    p.drawRoundedRect(track, 11, 11);
    p.setPen(Qt::NoPen);
    p.setBrush(isEnabled() ? foreground : QColor("#89888f"));
    p.drawEllipse(QPointF(isChecked() ? width() - 12.0 : 12.0, height() / 2.0),
                  7.8, 7.8);
  }
};

class Strength : public QWidget {
public:
  explicit Strength(int value) : value_(value) {
    setFixedSize(23, 19);
    setToolTip(QStringLiteral("Signal strength: %1%").arg(value));
    setAccessibleName(toolTip());
  }

protected:
  void paintEvent(QPaintEvent *) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    for (int index = 0; index < 4; ++index) {
      const int height = 5 + 3 * index;
      p.setBrush(index < (value_ + 24) / 25 ? foreground : QColor("#57565d"));
      p.drawRoundedRect(QRectF(2 + 5 * index, 17 - height, 3.2, height), 1, 1);
    }
  }

private:
  int value_;
};
QWidget *switchRow(const QString &title, Glyph glyphName,
                   QAbstractButton *&toggle) {
  auto *container = box("group");
  auto *row = new QHBoxLayout(container);
  row->setContentsMargins(14, 12, 14, 12);
  row->setSpacing(11);
  row->addWidget(icon(glyphName, foreground, 18));
  row->addWidget(label(title, "rowTitle"), 1);
  toggle = new Toggle(title);
  row->addWidget(toggle);
  return container;
}

} // namespace

Window::Window() {
  setWindowTitle("handshake");
  setWindowIcon(glyph(Glyph::Logo, blue, 32));
  setMinimumSize(600, 450);
  resize(890, 700);

  auto *root = new QWidget;
  auto *body = new QHBoxLayout(root);
  body->setContentsMargins(0, 0, 0, 0);
  body->setSpacing(0);
  createSidebar(body);
  createWorkspace(body);
  setCentralWidget(root);

  connect(&network_, &Network::changed, this, &Window::render);
  connect(&network_, &Network::notice, this, &Window::setNotice);
  noticeTimer_.setSingleShot(true);
  connect(&noticeTimer_, &QTimer::timeout, notice_, &QWidget::hide);
  auto *searchShortcut = new QShortcut(QKeySequence::Find, this);
  connect(searchShortcut, &QShortcut::activated, this,
          [this] { setSearchVisible(true); });
  auto *closeSearch = new QShortcut(Qt::Key_Escape, search_);
  closeSearch->setContext(Qt::WidgetShortcut);
  connect(closeSearch, &QShortcut::activated, this,
          [this] { setSearchVisible(false); });
  auto *refreshShortcut = new QShortcut(QKeySequence::Refresh, this);
  connect(refreshShortcut, &QShortcut::activated, this, [this] {
    if (scan_->isEnabled() && scan_->isVisible())
      network_.scan();
    else
      network_.refresh();
  });
  render();
}

void Window::createSidebar(QBoxLayout *outer) {
  auto *sidebar = box("sidebar");
  sidebar->setFixedWidth(212);
  auto *layout = new QVBoxLayout(sidebar);
  layout->setContentsMargins(12, 0, 12, 14);
  layout->setSpacing(4);

  auto *brand = new QWidget;
  brand->setFixedHeight(58);
  auto *brandRow = new QHBoxLayout(brand);
  brandRow->setContentsMargins(9, 0, 0, 0);
  brandRow->setSpacing(8);
  brandRow->addWidget(icon(Glyph::Logo, blue, 22));
  brandRow->addWidget(label("handshake", "brand"), 1);
  layout->addWidget(brand);
  layout->addSpacing(7);

  const auto nav = [this, layout](const QString &title, Glyph shape,
                                  Page page) {
    auto *item = button(title, shape);
    item->setProperty("role", "nav");
    item->setCheckable(true);
    navigation_.append(item);
    layout->addWidget(item);
    connect(item, &QPushButton::clicked, this, [this, page] { setPage(page); });
  };
  nav("Wi-Fi", Glyph::Wifi, Wifi);
  nav("Ethernet", Glyph::Wired, Wired);
  nav("VPN", Glyph::Shield, Vpn);
  nav("Mobile broadband", Glyph::Mobile, Mobile);
  layout->addSpacing(12);
  nav("Saved profiles", Glyph::Profiles, Profiles);
  nav("Active connections", Glyph::Globe, Active);
  layout->addStretch();

  layout->addWidget(switchRow("Networking", Glyph::Power, networkSwitch_));
  connect(networkSwitch_, &QAbstractButton::clicked, this,
          [this](bool enabled) {
            network_.setSwitch("NetworkingEnabled", enabled);
          });
  outer->addWidget(sidebar);
}

void Window::createWorkspace(QBoxLayout *outer) {
  auto *workspace = box("workspace");
  auto *layout = new QVBoxLayout(workspace);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);

  auto *header = box("header");
  header->setFixedHeight(58);
  auto *heading = new QHBoxLayout(header);
  heading->setContentsMargins(18, 0, 18, 0);
  heading->setSpacing(8);
  pageTitle_ = label({}, "pageTitle");
  heading->addWidget(pageTitle_, 1);
  searchButton_ = new QToolButton;
  searchButton_->setProperty("role", "iconButton");
  searchButton_->setIcon(glyph(Glyph::Search, foreground, 18));
  searchButton_->setToolTip("Search connections");
  searchButton_->setAccessibleName("Search connections");
  searchButton_->setCheckable(true);
  connect(searchButton_, &QToolButton::toggled, this,
          &Window::setSearchVisible);
  heading->addWidget(searchButton_);
  new_ = button("Add", Glyph::Plus);
  new_->setAccessibleName("Add connection");
  new_->setToolTip("Add connection");
  heading->addWidget(new_);
  layout->addWidget(header);
  buildNewMenu();

  workspaceScroll_ = new QScrollArea;
  workspaceScroll_->setWidgetResizable(true);
  workspaceScroll_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  auto *canvas = new QWidget;
  auto *canvasLayout = new QVBoxLayout(canvas);
  canvasLayout->setContentsMargins(20, 27, 20, 25);
  auto *column = new QWidget;
  column->setMaximumWidth(660);
  column->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
  auto *content = new QVBoxLayout(column);
  content->setContentsMargins(0, 0, 0, 0);
  content->setSpacing(12);
  auto *center = new QHBoxLayout;
  center->addStretch();
  center->addWidget(column, 100);
  center->addStretch();
  canvasLayout->addLayout(center);
  canvasLayout->addStretch();
  workspaceScroll_->setWidget(canvas);
  layout->addWidget(workspaceScroll_, 1);

  notice_ = label({}, nullptr, true);
  notice_->setObjectName("notice");
  notice_->setTextInteractionFlags(Qt::TextSelectableByMouse);
  notice_->hide();
  content->addWidget(notice_);

  search_ = new QLineEdit;
  search_->setObjectName("search");
  search_->setClearButtonEnabled(true);
  search_->setAccessibleName("Search connections");
  search_->setPlaceholderText("Search connections");
  search_->addAction(glyph(Glyph::Search, muted, 17),
                     QLineEdit::LeadingPosition);
  search_->hide();
  content->addWidget(search_);
  connect(search_, &QLineEdit::textChanged, this, &Window::renderRows);

  wifiSwitchRow_ = switchRow("Wi-Fi", Glyph::Wifi, wifiSwitch_);
  mobileSwitchRow_ = switchRow("Mobile data", Glyph::Mobile, mobileSwitch_);
  content->addWidget(wifiSwitchRow_);
  content->addWidget(mobileSwitchRow_);
  connect(wifiSwitch_, &QAbstractButton::clicked, this, [this](bool enabled) {
    network_.setSwitch("WirelessEnabled", enabled);
  });
  connect(mobileSwitch_, &QAbstractButton::clicked, this,
          [this](bool enabled) { network_.setSwitch("WwanEnabled", enabled); });

  portal_ = button("Open network sign-in page", Glyph::Arrow);
  content->addWidget(portal_, 0, Qt::AlignLeft);
  connect(portal_, &QPushButton::clicked, this, [this] {
    const QUrl url(network_.state().portalUrl);
    if ((url.scheme() == "http" || url.scheme() == "https") &&
        !QDesktopServices::openUrl(url))
      setNotice("Could not open the sign-in page in your browser.", true);
  });

  auto *listHeading = new QHBoxLayout;
  listHeading->setContentsMargins(2, 4, 0, 0);
  sectionTitle_ = label({}, "sectionTitle");
  listHeading->addWidget(sectionTitle_, 1);
  scan_ = button("Scan", Glyph::Refresh);
  listHeading->addWidget(scan_);
  content->addLayout(listHeading);
  connect(scan_, &QPushButton::clicked, &network_, &Network::scan);

  rows_ = box("group");
  rowsLayout_ = new QVBoxLayout(rows_);
  rowsLayout_->setContentsMargins(4, 4, 4, 4);
  rowsLayout_->setSpacing(0);
  content->addWidget(rows_);
  outer->addWidget(workspace, 1);
}

void Window::buildNewMenu() {
  auto *menu = new QMenu(new_);
  menu->addAction(glyph(Glyph::Wifi, blue), "Wi-Fi profile…", this,
                  [this] { createProfile(Kind::Wifi); });
  auto *hidden =
      menu->addAction(glyph(Glyph::Eye, blue), "Join hidden network…", this,
                      [this] { createWireless(false); });
  auto *hotspot =
      menu->addAction(glyph(Glyph::Wifi, blue), "Start Wi-Fi hotspot…", this,
                      [this] { createWireless(true); });
  menu->addAction(glyph(Glyph::Wired, blue), "Ethernet profile…", this,
                  [this] { createProfile(Kind::Ethernet); });
  menu->addAction(glyph(Glyph::Mobile, blue), "Mobile broadband profile…", this,
                  [this] { createProfile(Kind::Mobile); });
  menu->addSeparator();
  menu->addAction(glyph(Glyph::Download, blue), "Import connection or VPN…",
                  this, &Window::importProfile);
  connect(menu, &QMenu::aboutToShow, this, [this, hidden, hotspot] {
    const auto &state = network_.state();
    hidden->setEnabled(state.networking && state.wifiAvailable && state.wifi);
    const bool canStartHotspot =
        std::ranges::any_of(state.devices, [](const Entry &entry) {
          return entry.available && entry.hotspotCapable;
        });
    hotspot->setEnabled(hidden->isEnabled() && canStartHotspot);
    hotspot->setToolTip(
        canStartHotspot
            ? QString()
            : "No available Wi-Fi adapter supports access point mode");
  });
  new_->setMenu(menu);
}

void Window::setPage(Page page) {
  if (page != page_) {
    page_ = page;
    setSearchVisible(false);
    workspaceScroll_->verticalScrollBar()->setValue(0);
  }
  render();
}

void Window::setSearchVisible(bool visible) {
  const QSignalBlocker blocker(searchButton_);
  searchButton_->setChecked(visible);
  search_->setVisible(visible);
  if (visible) {
    search_->setFocus();
    search_->selectAll();
  } else {
    if (search_->hasFocus())
      searchButton_->setFocus();
    search_->clear();
  }
}

void Window::render() {
  const auto &state = network_.state();
  const bool hasMobile =
      state.mobileAvailable ||
      std::ranges::any_of(state.profiles, [](const Entry &entry) {
        return entry.kind == Kind::Mobile;
      });
  if (page_ == Mobile && !hasMobile)
    page_ = Wifi;
  for (qsizetype index = 0; index < navigation_.size(); ++index)
    navigation_[index]->setChecked(index == page_);
  navigation_[Mobile]->setVisible(hasMobile);

  networkSwitch_->setChecked(state.networking);
  networkSwitch_->setEnabled(state.running);
  wifiSwitch_->setChecked(state.wifi && state.wifiHardware);
  wifiSwitch_->setEnabled(state.running && state.networking &&
                          state.wifiAvailable && state.wifiHardware);
  wifiSwitch_->setToolTip(state.wifiHardware
                              ? "Enable or disable Wi-Fi"
                              : "Wi-Fi is blocked by the hardware switch");
  wifiSwitchRow_->setVisible(page_ == Wifi && state.running);
  mobileSwitchRow_->setVisible(page_ == Mobile && state.mobileAvailable);
  mobileSwitch_->setEnabled(state.running && state.networking &&
                            state.mobileAvailable && state.mobileHardware);
  mobileSwitch_->setChecked(state.mobile && state.mobileHardware);
  new_->setEnabled(state.running);

  scan_->setVisible(page_ == Wifi && state.running);
  scan_->setEnabled(state.networking && state.wifi && state.wifiAvailable &&
                    !state.scanning);
  scan_->setText(state.scanning ? "Scanning…" : "Scan");
  sectionTitle_->setVisible(page_ == Wifi && state.running);
  sectionTitle_->setText("Nearby networks");

  const QStringList titles = {
      "Wi-Fi",          "Ethernet",          "VPN", "Mobile broadband",
      "Saved profiles", "Active connections"};
  const QStringList placeholders = {
      "Search Wi-Fi networks", "Search Ethernet connections",
      "Search VPN profiles",   "Search mobile connections",
      "Search saved profiles", "Search active connections"};
  pageTitle_->setText(titles.at(page_));
  search_->setPlaceholderText(placeholders.at(page_));

  const QUrl portalUrl(state.portalUrl);
  portal_->setVisible(
      (page_ == Wifi || page_ == Active) &&
      state.connectivity == NM_CONNECTIVITY_PORTAL &&
      (portalUrl.scheme() == "http" || portalUrl.scheme() == "https"));
  renderRows();
}

QVector<Entry> Window::pageEntries() const {
  const auto &state = network_.state();
  if (page_ == Wifi) {
    auto entries = state.nearby;
    for (const auto &active : state.active) {
      if (active.kind == Kind::Wifi &&
          !std::ranges::any_of(entries, [&active](const Entry &entry) {
            return entry.activePath == active.activePath;
          })) {
        entries.prepend(active);
      }
    }
    return entries;
  }
  if (page_ == Active)
    return state.active;
  if (page_ == Profiles)
    return state.profiles;

  QVector<Entry> entries;
  const Kind kind = page_ == Vpn     ? Kind::Vpn
                    : page_ == Wired ? Kind::Ethernet
                                     : Kind::Mobile;
  if (page_ != Vpn) {
    for (const auto &device : state.devices) {
      if (device.kind == kind)
        entries.append(device);
    }
  }
  for (const auto &profile : state.profiles) {
    if (profile.kind == kind)
      entries.append(profile);
  }
  return entries;
}

void Window::renderRows() {
  const auto &state = network_.state();
  const auto entries = pageEntries();
  const auto query = search_->text().trimmed();
  QVector<Entry> visible;
  QVector<QString> signatures;
  for (const auto &entry : entries) {
    if (query.isEmpty() || entry.name.contains(query, Qt::CaseInsensitive) ||
        entry.description.contains(query, Qt::CaseInsensitive) ||
        entry.interfaceName.contains(query, Qt::CaseInsensitive)) {
      visible.append(entry);
      signatures.append(signature(entry).join(QChar(0x1f)) + QChar(0x1f) +
                        connectionStatus(entry, state));
    }
  }

  QString emptyTitle;
  QString emptyBody;
  if (visible.isEmpty()) {
    if (state.loading) {
      emptyTitle = "Connecting to NetworkManager…";
    } else if (!state.running) {
      emptyTitle = "NetworkManager unavailable";
      emptyBody =
          state.error.isEmpty()
              ? "Start the NetworkManager service to view your connections."
              : state.error;
    } else if (!query.isEmpty() && !entries.isEmpty()) {
      emptyTitle = "No matching connections";
    } else if (page_ == Wifi) {
      if (!state.wifiAvailable) {
        emptyTitle = "No Wi-Fi adapter";
        emptyBody = "Connect a Wi-Fi adapter managed by NetworkManager.";
      } else if (!state.networking) {
        emptyTitle = "Networking is off";
        emptyBody = "Turn on Networking to connect.";
      } else if (!state.wifi || !state.wifiHardware) {
        emptyTitle = "Wi-Fi is off";
        emptyBody = state.wifiHardware
                        ? "Turn on Wi-Fi to find nearby networks."
                        : "Check your hardware switch.";
      } else {
        emptyTitle = "No nearby networks found";
        emptyBody = "Scan again or use Add to join a hidden network.";
      }
    } else if (page_ == Active) {
      emptyTitle = "No active connections";
    } else {
      emptyTitle = "No connections";
      emptyBody = page_ == Vpn ? "Use Add to import a VPN configuration."
                               : "Use Add to create or import a profile.";
    }
  }
  const auto empty = emptyTitle + "\n" + emptyBody;
  if (signatures == rowSignatures_ && empty == emptySignature_)
    return;

  rowSignatures_ = std::move(signatures);
  emptySignature_ = empty;
  const auto *focus = QApplication::focusWidget();
  const auto focusKey = focus && rows_->isAncestorOf(focus)
                            ? focus->property("entryKey").toString()
                            : QString();
  clearLayout(rowsLayout_);

  if (visible.isEmpty()) {
    auto *placeholder = new QWidget;
    auto *layout = new QVBoxLayout(placeholder);
    layout->setContentsMargins(14, 26, 14, 26);
    layout->setSpacing(6);
    auto *title = label(emptyTitle, "rowTitle", true);
    title->setAlignment(Qt::AlignCenter);
    layout->addWidget(title);
    if (!emptyBody.isEmpty()) {
      auto *message = label(emptyBody, "muted", true);
      message->setAlignment(Qt::AlignCenter);
      layout->addWidget(message);
    }
    rowsLayout_->addWidget(placeholder);
    return;
  }

  for (const auto &entry : visible) {
    if (rowsLayout_->count())
      rowsLayout_->addWidget(separator());

    auto *row = new QPushButton;
    row->setProperty("role", "row");
    row->setProperty("entryKey", entry.key);
    row->setCursor(Qt::PointingHandCursor);
    row->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    const QString status = connectionStatus(entry, state);
    row->setAccessibleName(entry.name + ", " + status + ", connection details");
    row->setToolTip(entry.name);

    auto *contents = new QWidget;
    contents->setAttribute(Qt::WA_TransparentForMouseEvents);
    auto *inside = new QHBoxLayout(contents);
    inside->setContentsMargins(0, 0, 0, 0);
    inside->setSpacing(10);
    inside->addWidget(
        icon(entryIcon(entry.kind), entry.active ? blue : foreground, 20));
    auto *name = new QVBoxLayout;
    name->setContentsMargins(0, 0, 0, 0);
    name->setSpacing(2);
    name->addWidget(new RowLabel(entry.name, "rowTitle"));
    name->addWidget(new RowLabel(status, entry.active ? "connected" : "small"));
    inside->addLayout(name, 1);
    if (entry.kind == Kind::Wifi && !entry.profile &&
        entry.security != Security::Open && entry.security != Security::Owe)
      inside->addWidget(icon(Glyph::Lock, muted, 14));
    if (entry.signal >= 0)
      inside->addWidget(new Strength(entry.signal));
    inside->addWidget(icon(Glyph::Chevron, muted, 16));
    auto *rowLayout = new QHBoxLayout(row);
    rowLayout->setContentsMargins(11, 5, 9, 5);
    rowLayout->addWidget(contents);
    rowsLayout_->addWidget(row);
    connect(row, &QPushButton::clicked, this,
            [this, entry] { showDetails(entry); });
    if (entry.key == focusKey)
      row->setFocus();
  }
}

void Window::showDetails(const Entry &entry) {
  QDialog dialog(this);
  dialog.setWindowTitle("Connection details");
  dialog.setMinimumWidth(390);

  auto *layout = new QVBoxLayout(&dialog);
  layout->setContentsMargins(20, 18, 20, 18);
  layout->setSpacing(12);

  auto *header = new QHBoxLayout;
  header->addWidget(icon(entryIcon(entry.kind), blue, 22), 0, Qt::AlignTop);
  auto *titles = new QVBoxLayout;
  titles->setSpacing(2);
  auto *title = label(entry.name, "dialogHeading", true);
  title->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
  titles->addWidget(title);
  auto *status = label(entry.description, "muted", true);
  titles->addWidget(status);
  header->addLayout(titles, 1);
  layout->addLayout(header);

  auto fields = entry.details;
  if (!entry.interfaceName.isEmpty())
    fields.prepend({"Interface", entry.interfaceName});
  if (entry.signal >= 0)
    fields.prepend(
        {"Signal strength", QStringLiteral("%1%").arg(entry.signal)});
  if (fields.isEmpty())
    fields.append({"Type", kindName(entry.kind)});
  dialog.resize(480, qBound(225, 133 + int(fields.size()) * 34, 500));

  auto *scroll = new QScrollArea;
  scroll->setWidgetResizable(true);
  auto *info = box("group");
  auto *properties = new QVBoxLayout(info);
  properties->setContentsMargins(12, 10, 12, 10);
  properties->setSpacing(8);
  for (const auto &[name, value] : fields) {
    if (properties->count())
      properties->addWidget(separator());
    auto *field = new QHBoxLayout;
    field->setSpacing(12);
    field->addWidget(label(name, "muted", true), 2, Qt::AlignTop);
    auto *text = label(value, nullptr, true);
    text->setTextInteractionFlags(Qt::TextSelectableByMouse |
                                  Qt::TextSelectableByKeyboard);
    text->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    field->addWidget(text, 3);
    properties->addLayout(field);
  }
  properties->addStretch();
  scroll->setWidget(info);
  layout->addWidget(scroll, 1);

  auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
  buttons->button(QDialogButtonBox::Close)->setIcon(QIcon());
  auto *action = buttons->addButton("Connect", QDialogButtonBox::ActionRole);
  action->setProperty("role", "primary");
  action->setAutoDefault(false);
  connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
  auto *footer = new QHBoxLayout;

  const auto currentEntry = [this, entry]() -> std::optional<Entry> {
    const auto entries = pageEntries();
    const auto it = std::ranges::find(entries, entry.key, &Entry::key);
    return it == entries.end() ? std::nullopt : std::optional<Entry>(*it);
  };
  const auto update = [this, currentEntry, action, status] {
    const auto current = currentEntry();
    const auto &state = network_.state();
    if (!current) {
      action->setEnabled(false);
      status->setText("Connection unavailable");
      return;
    }
    const bool canStop = current->active || current->connecting;
    action->setText(current->active       ? "Disconnect"
                    : current->connecting ? "Cancel connection"
                                          : "Connect");
    action->setEnabled(state.running &&
                       (canStop || (state.networking && current->available)));
    status->setText(connectionStatus(*current, state));
  };
  connect(&network_, &Network::changed, &dialog, update);
  update();

  std::function<void()> chosen;
  connect(action, &QPushButton::clicked, &dialog, [&] {
    if (auto current = currentEntry()) {
      chosen = [this, current = *current] {
        if (current.active || current.connecting)
          network_.disconnect(current);
        else
          connectEntry(current);
      };
    }
    dialog.accept();
  });
  if (std::ranges::any_of(
          network_.state().profiles,
          [&entry](const Entry &saved) { return saved.uuid == entry.uuid; })) {
    auto *edit =
        buttons->addButton("Edit profile", QDialogButtonBox::ActionRole);
    connect(edit, &QPushButton::clicked, &dialog, [&] {
      chosen = [this, uuid = entry.uuid] { editProfile(uuid); };
      dialog.accept();
    });
    auto *more = new QToolButton;
    more->setProperty("role", "iconButton");
    more->setIcon(glyph(Glyph::More, foreground, 18));
    more->setAccessibleName("Profile actions");
    more->setToolTip("Profile actions");
    more->setPopupMode(QToolButton::InstantPopup);
    auto *menu = new QMenu(more);
    menu->addAction("Export profile with secrets…", &dialog, [&] {
      chosen = [this, entry] { exportProfile(entry); };
      dialog.accept();
    });
    menu->addAction("Remove profile…", &dialog, [&] {
      chosen = [this, entry] { removeProfile(entry); };
      dialog.accept();
    });
    more->setMenu(menu);
    footer->addWidget(more, 0, Qt::AlignLeft);
  }

  footer->addWidget(buttons, 1);
  layout->addLayout(footer);
  dialog.exec();
  if (chosen)
    chosen();
}

void Window::setNotice(const QString &message, bool error) {
  if (message.isEmpty())
    return;
  notice_->setText(message);
  notice_->setProperty("error", error);
  notice_->style()->unpolish(notice_);
  notice_->style()->polish(notice_);
  notice_->show();
  noticeTimer_.start(error ? 11000 : 4500);
}

void Window::connectEntry(const Entry &entry) {
  if (!entry.uuid.isEmpty() || entry.kind != Kind::Wifi ||
      entry.ssid.isEmpty()) {
    network_.activate(entry);
    return;
  }
  auto draft = wirelessProfile(entry.ssid, entry.security, false, false);
  if (entry.security == Security::Enterprise ||
      entry.security == Security::SuiteB) {
    ProfileEditor editor(std::move(draft), "Join " + entry.name, "Connect",
                         true, this);
    if (editor.exec() == QDialog::Accepted)
      network_.activate(entry, editor.connection(), editor.remember());
    return;
  }
  QString password;
  bool remember = true;
  if (entry.security != Security::Open && entry.security != Security::Owe &&
      !requestWifiPassword(this, entry, password, remember))
    return;
  setWifiSecurity(draft.get(), entry.security, password);
  network_.activate(entry, draft.get(), remember);
}

void Window::editProfile(const QString &uuid) {
  const auto version = network_.profileVersion(uuid);
  auto draft = network_.profile(uuid);
  if (!draft) {
    setNotice("This profile is no longer available.", true);
    return;
  }
  ProfileEditor editor(std::move(draft), "Edit connection profile",
                       "Save changes", false, this);
  if (editor.exec() == QDialog::Accepted)
    network_.save(editor.connection(), uuid, version);
}

void Window::createProfile(Kind kind) {
  ProfileEditor editor(basicProfile(kind), "New " + kindName(kind) + " profile",
                       "Save profile", false, this);
  if (editor.exec() == QDialog::Accepted) {
    network_.save(editor.connection(), {});
    setPage(Profiles);
  }
}

void Window::createWireless(bool hotspot) {
  auto draft =
      wirelessProfile(hotspot ? QByteArray("handshake Hotspot") : QByteArray(),
                      Security::Personal, !hotspot, hotspot);
  const auto &devices = network_.state().devices;
  QVector<Entry> adapters;
  for (const auto &entry : devices) {
    if (entry.kind == Kind::Wifi && entry.available &&
        (!hotspot || entry.hotspotCapable))
      adapters.append(entry);
  }
  Entry target;
  target.kind = Kind::Wifi;
  if (adapters.isEmpty()) {
    setNotice("No compatible Wi-Fi adapter is ready.", true);
    return;
  }
  target.device = adapters.front().device;
  target.interfaceName = adapters.front().interfaceName;
  if (adapters.size() > 1) {
    QStringList interfaces;
    for (const auto &adapter : adapters)
      interfaces.append(adapter.interfaceName);
    bool accepted = false;
    const auto selected =
        QInputDialog::getItem(this, "Choose Wi-Fi adapter", "Interface",
                              interfaces, 0, false, &accepted);
    if (!accepted)
      return;
    const auto &adapter = adapters[interfaces.indexOf(selected)];
    target.interfaceName = adapter.interfaceName;
    target.device = adapter.device;
  }
  if (hotspot) {
    auto *setting = nm_connection_get_setting_connection(draft.get());
    g_object_set(setting, NM_SETTING_CONNECTION_INTERFACE_NAME,
                 target.interfaceName.toUtf8().constData(), nullptr);
  }
  ProfileEditor editor(std::move(draft),
                       hotspot ? "Start Wi-Fi hotspot" : "Join hidden Wi-Fi",
                       hotspot ? "Start hotspot" : "Connect", true, this);
  if (editor.exec() == QDialog::Accepted)
    network_.activate(target, editor.connection(), editor.remember());
}

void Window::importProfile() {
  const auto path = QFileDialog::getOpenFileName(
      this, "Import connection profile", {},
      "Connection files (*.nmconnection *.ovpn *.conf);;All files (*)");
  if (!path.isEmpty()) {
    network_.importProfile(path);
    setPage(Profiles);
  }
}

void Window::exportProfile(const Entry &entry) {
  auto suggested = entry.name;
  suggested.replace('/', '_');
  const auto path = QFileDialog::getSaveFileName(
      this, "Export profile with secrets",
      suggested + ".nmconnection", "NetworkManager profiles (*.nmconnection)");
  if (!path.isEmpty())
    network_.exportProfile(entry.uuid, path);
}

void Window::removeProfile(const Entry &entry) {
  QMessageBox box(QMessageBox::Question, "Remove connection profile",
                  "Remove the saved profile for “" + entry.name + "”?",
                  QMessageBox::Yes | QMessageBox::Cancel, this);
  box.setTextFormat(Qt::PlainText);
  box.setDefaultButton(QMessageBox::Cancel);
  box.button(QMessageBox::Yes)->setText("Remove profile");
  if (box.exec() == QMessageBox::Yes)
    network_.remove(entry.uuid);
}
