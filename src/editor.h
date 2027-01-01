#pragma once

#include "network.h"

#include <QDialog>
#include <functional>

class QCheckBox;
class QLabel;
class QLineEdit;
class QTabWidget;
class QVBoxLayout;

class ProfileEditor : public QDialog {
public:
    ProfileEditor(ConnectionPtr connection, QString title, QString action, bool showRemember, QWidget *parent);
    NMConnection *connection() const { return connection_.get(); }
    bool remember() const;

private:
    void addIdentity();
    void addWifi();
    void addLink();
    void addMobile();
    void addVpn();
    void addWireGuard();
    void addIp(int family);
    void commit();

    ConnectionPtr connection_;
    QTabWidget *tabs_;
    QLabel *error_;
    QCheckBox *remember_ = nullptr;
    QVector<std::function<QString(NMConnection *)>> apply_;
};

ConnectionPtr wirelessProfile(const QByteArray &ssid, Security security, bool hidden, bool hotspot);
ConnectionPtr basicProfile(Kind kind);

bool requestWifiPassword(QWidget *parent, const Entry &entry, QString &password, bool &remember);
