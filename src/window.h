#pragma once

#include "network.h"

#include <QMainWindow>
#include <QTimer>

class QAbstractButton;
class QBoxLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QScrollArea;
class QToolButton;
class QWidget;

class Window : public QMainWindow {
public:
    Window();

private:
    enum Page { Wifi, Wired, Vpn, Mobile, Profiles, Active };
    void setPage(Page page);
    void render();
    void renderRows();
    void showDetails(const Entry &entry);
    void setSearchVisible(bool visible);
    void createSidebar(QBoxLayout *layout);
    void createWorkspace(QBoxLayout *layout);
    void buildNewMenu();
    void setNotice(const QString &message, bool error);
    void connectEntry(const Entry &entry);
    void editProfile(const QString &uuid);
    void createProfile(Kind kind);
    void createWireless(bool hotspot);
    void importProfile();
    void exportProfile(const Entry &entry);
    void removeProfile(const Entry &entry);
    QVector<Entry> pageEntries() const;

    Network network_;
    Page page_ = Wifi;
    QList<QPushButton *> navigation_;
    QVector<QString> rowSignatures_;
    QString emptySignature_;
    QTimer noticeTimer_;
    QWidget *rows_;
    QWidget *wifiSwitchRow_;
    QWidget *mobileSwitchRow_;
    QBoxLayout *rowsLayout_;
    QScrollArea *workspaceScroll_;
    QLineEdit *search_;
    QToolButton *searchButton_;
    QLabel *pageTitle_;
    QLabel *sectionTitle_;
    QLabel *notice_;
    QPushButton *scan_;
    QPushButton *new_;
    QAbstractButton *networkSwitch_;
    QAbstractButton *wifiSwitch_;
    QAbstractButton *mobileSwitch_;
    QPushButton *portal_;
};
