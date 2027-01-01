#pragma once

#include <QObject>
#include <QStringList>
#include <QPair>
#include <QVector>
#include <QTimer>
#include <memory>

#include <glib.h>

// libnm's error declarations need C linkage with older headers.
extern "C" {
#include <nm-errors.h>
}
#include <NetworkManager.h>

struct GObjectDeleter {
    void operator()(gpointer value) const { if (value) g_object_unref(value); }
};

template <typename T>
using GObjectPtr = std::unique_ptr<T, GObjectDeleter>;
using ConnectionPtr = GObjectPtr<NMConnection>;

QString fromNm(const char *text);
QString ssidName(GBytes *bytes);

enum class Kind { Wifi, Ethernet, Vpn, Mobile, Other };
enum class Security { Open, Personal, Sae, Enterprise, SuiteB, Owe, Legacy };
QString kindName(Kind kind);
QString securityName(Security security);
Kind connectionKind(const QString &type);

struct Entry {
    QString key;
    QString name;
    QString description;
    QString uuid;
    QString device;
    QString accessPoint;
    QString activePath;
    QString interfaceName;
    QByteArray ssid;
    Kind kind = Kind::Other;
    Security security = Security::Open;
    int signal = -1;
    bool profile = false;
    bool active = false;
    bool connecting = false;
    bool available = true;
    bool autoConnect = false;
    bool hotspotCapable = false;
    QList<QPair<QString, QString>> details;
};

struct NetworkState {
    bool loading = true;
    bool running = false;
    bool networking = false;
    bool wifi = false;
    bool wifiAvailable = false;
    bool wifiHardware = true;
    bool mobile = false;
    bool mobileAvailable = false;
    bool mobileHardware = true;
    bool scanning = false;
    QString error;
    QString version;
    QString portalUrl;
    QString primaryKey;
    NMConnectivityState connectivity = NM_CONNECTIVITY_UNKNOWN;
    QVector<Entry> active;
    QVector<Entry> nearby;
    QVector<Entry> profiles;
    QVector<Entry> devices;
};

ConnectionPtr newProfile(const QString &name, const char *type);
void setWifiSecurity(NMConnection *connection, Security security, const QString &password);

class Network : public QObject {
    Q_OBJECT

public:
    explicit Network(QObject *parent = nullptr);
    ~Network() override;

    const NetworkState &state() const { return state_; }
    ConnectionPtr profile(const QString &uuid) const;
    void refresh();
    void scan();
    void setSwitch(const char *property, bool enabled);
    void activate(const Entry &entry, NMConnection *draft = nullptr, bool remember = true);
    void disconnect(const Entry &entry);
    quint64 profileVersion(const QString &uuid) const;
    void save(NMConnection *connection, const QString &originalUuid, quint64 originalVersion = 0);
    void remove(const QString &uuid);
    void importProfile(const QString &filename);
    void exportProfile(const QString &uuid, const QString &filename);

Q_SIGNALS:
    void changed();
    void notice(const QString &message, bool error);

private:
    struct ProfileExport;
    void fetchExportSecrets(NMRemoteConnection *saved, const std::shared_ptr<ProfileExport> &exporting);
    void writeProfileExport(const ProfileExport &exporting);
    void start();
    void scheduleRefresh();
    void finish(const QString &action, GError *error);
    void watchActivation(NMActiveConnection *active);
    void update(NMRemoteConnection *remote, NMConnection *connection, quint64 version);
    NMRemoteConnection *remote(const QString &uuid) const;
    NMDevice *device(const QString &path) const;

    NetworkState state_;
    GObjectPtr<NMClient> client_;
    GObjectPtr<GCancellable> cancel_{g_cancellable_new()};
    QTimer refreshTimer_;
    QTimer pollTimer_;
};
