#include "network.h"

#include <QAbstractEventDispatcher>
#include <QFile>
#include <QHash>
#include <QFileInfo>
#include <QDir>
#include <QPointer>
#include <QProcess>
#include <QSaveFile>

#include <algorithm>
#include <functional>

namespace {
template <typename T>
QVector<T *> objects(const GPtrArray *array)
{
    QVector<T *> result;
    if (array) {
        result.reserve(array->len);
        for (guint index = 0; index < array->len; ++index)
            result.append(static_cast<T *>(array->pdata[index]));
    }
    return result;
}

QStringList addresses(NMIPConfig *config)
{
    QStringList result;
    for (auto *address : objects<NMIPAddress>(nm_ip_config_get_addresses(config))) {
        result.append(QStringLiteral("%1/%2").arg(fromNm(nm_ip_address_get_address(address)))
                                             .arg(nm_ip_address_get_prefix(address)));
    }
    return result;
}

QStringList strings(const char *const *values)
{
    QStringList result;
    if (values) {
        for (; *values; ++values)
            result.append(fromNm(*values));
    }
    return result;
}

void detail(Entry &entry, const QString &label, const QString &value)
{
    if (!value.isEmpty())
        entry.details.append({label, value});
}

void ipDetails(Entry &entry, NMIPConfig *config, const QString &family)
{
    if (!config)
        return;
    detail(entry, family + " address", addresses(config).join("\n"));
    detail(entry, family + " gateway", fromNm(nm_ip_config_get_gateway(config)));
    detail(entry, family + " DNS", strings(nm_ip_config_get_nameservers(config)).join(", "));
}

Security apSecurity(NMAccessPoint *ap)
{
    const auto flags = nm_access_point_get_wpa_flags(ap) | nm_access_point_get_rsn_flags(ap);
    if (flags & NM_802_11_AP_SEC_KEY_MGMT_EAP_SUITE_B_192) return Security::SuiteB;
    if (flags & NM_802_11_AP_SEC_KEY_MGMT_802_1X) return Security::Enterprise;
    if (flags & NM_802_11_AP_SEC_KEY_MGMT_PSK) return Security::Personal;
    if (flags & NM_802_11_AP_SEC_KEY_MGMT_SAE) return Security::Sae;
    if (flags & (NM_802_11_AP_SEC_KEY_MGMT_OWE | NM_802_11_AP_SEC_KEY_MGMT_OWE_TM)) return Security::Owe;
    if (nm_access_point_get_flags(ap) & NM_802_11_AP_FLAGS_PRIVACY) return Security::Legacy;
    return Security::Open;
}

const char *keyManagement(Security security)
{
    switch (security) {
    case Security::Personal: return "wpa-psk";
    case Security::Sae: return "sae";
    case Security::Enterprise: return "wpa-eap";
    case Security::SuiteB: return "wpa-eap-suite-b-192";
    case Security::Owe: return "owe";
    case Security::Legacy: return "none";
    case Security::Open: return nullptr;
    }
    return nullptr;
}

Kind deviceKind(NMDevice *device)
{
    switch (nm_device_get_device_type(device)) {
    case NM_DEVICE_TYPE_WIFI: return Kind::Wifi;
    case NM_DEVICE_TYPE_ETHERNET: return Kind::Ethernet;
    case NM_DEVICE_TYPE_MODEM: return Kind::Mobile;
    case NM_DEVICE_TYPE_WIREGUARD: return Kind::Vpn;
    default: return Kind::Other;
    }
}

QString deviceState(NMDevice *device)
{
    switch (nm_device_get_state(device)) {
    case NM_DEVICE_STATE_UNMANAGED: return "Unmanaged";
    case NM_DEVICE_STATE_UNAVAILABLE: return "Unavailable";
    case NM_DEVICE_STATE_DISCONNECTED: return "Disconnected";
    case NM_DEVICE_STATE_ACTIVATED: return "Connected";
    case NM_DEVICE_STATE_DEACTIVATING: return "Disconnecting";
    case NM_DEVICE_STATE_FAILED: return "Connection failed";
    case NM_DEVICE_STATE_UNKNOWN: return "Unknown";
    default: return "Connecting";
    }
}

Entry fromProfile(NMConnection *connection)
{
    Entry entry;
    auto *setting = nm_connection_get_setting_connection(connection);
    entry.uuid = fromNm(nm_setting_connection_get_uuid(setting));
    entry.key = "profile:" + entry.uuid;
    entry.name = fromNm(nm_setting_connection_get_id(setting));
    const QString type = fromNm(nm_setting_connection_get_connection_type(setting));
    entry.kind = connectionKind(type);
    entry.description = entry.kind == Kind::Other ? type : kindName(entry.kind);
    entry.interfaceName = fromNm(nm_setting_connection_get_interface_name(setting));
    entry.profile = true;
    entry.autoConnect = nm_setting_connection_get_autoconnect(setting);
    if (auto *wifi = nm_connection_get_setting_wireless(connection)) {
        if (auto *ssid = nm_setting_wireless_get_ssid(wifi))
            detail(entry, "SSID", ssidName(ssid));
        if (fromNm(nm_setting_wireless_get_mode(wifi)) == "ap")
            entry.description = "Wi-Fi hotspot";
    }
    if (auto *vpn = nm_connection_get_setting_vpn(connection))
        detail(entry, "VPN service", fromNm(nm_setting_vpn_get_service_type(vpn)).section('.', -1));
    detail(entry, "Automatic connection", entry.autoConnect ? "Enabled" : "Disabled");
    detail(entry, "UUID", entry.uuid);
    return entry;
}

Entry fromAccessPoint(NMDeviceWifi *wifi, NMAccessPoint *ap)
{
    Entry entry;
    auto *ssid = nm_access_point_get_ssid(ap);
    gsize length = 0;
    const auto *data = static_cast<const char *>(g_bytes_get_data(ssid, &length));
    entry.ssid = QByteArray(data, static_cast<qsizetype>(length));
    entry.kind = Kind::Wifi;
    entry.name = ssidName(ssid);
    entry.security = apSecurity(ap);
    entry.signal = nm_access_point_get_strength(ap);
    entry.device = fromNm(nm_object_get_path(NM_OBJECT(wifi)));
    entry.accessPoint = fromNm(nm_object_get_path(NM_OBJECT(ap)));
    entry.interfaceName = fromNm(nm_device_get_iface(NM_DEVICE(wifi)));
    entry.key = "wifi:" + QString::fromLatin1(entry.ssid.toHex()) + ":" + QString::number(int(entry.security));
    const auto frequency = nm_access_point_get_frequency(ap);
    const QString band = frequency >= 5925 ? "6 GHz" : frequency >= 4900 ? "5 GHz" : "2.4 GHz";
    entry.description = securityName(entry.security);
    if (frequency)
        entry.description += "  ·  " + band;
    detail(entry, "Security", securityName(entry.security));
    detail(entry, "BSSID", fromNm(nm_access_point_get_bssid(ap)));
    if (frequency)
        detail(entry, "Frequency", QStringLiteral("%1 MHz · Channel %2").arg(frequency).arg(nm_utils_wifi_freq_to_channel(frequency)));
    return entry;
}

using Callback = std::function<void(GObject *, GAsyncResult *)>;

void complete(GObject *object, GAsyncResult *result, gpointer data)
{
    std::unique_ptr<Callback> callback(static_cast<Callback *>(data));
    (*callback)(object, result);
}

QString activationFailure(guint reason)
{
    switch (reason) {
    case NM_ACTIVE_CONNECTION_STATE_REASON_NO_SECRETS: return "Required credentials are missing. Check the saved profile or your desktop password prompt.";
    case NM_ACTIVE_CONNECTION_STATE_REASON_LOGIN_FAILED: return "Authentication failed. Check the credentials and try again.";
    case NM_ACTIVE_CONNECTION_STATE_REASON_IP_CONFIG_INVALID: return "NetworkManager could not configure an IP address.";
    case NM_ACTIVE_CONNECTION_STATE_REASON_CONNECT_TIMEOUT: return "The connection attempt timed out.";
    case NM_ACTIVE_CONNECTION_STATE_REASON_SERVICE_START_FAILED: return "The network service could not start. Check that the required VPN plugin is installed.";
    default: return QStringLiteral("NetworkManager could not establish the connection (reason %1).").arg(reason);
    }
}
}

QString fromNm(const char *text) { return text ? QString::fromUtf8(text) : QString(); }

QString ssidName(GBytes *bytes)
{
    if (!bytes)
        return {};
    gsize length = 0;
    const auto *data = static_cast<const guint8 *>(g_bytes_get_data(bytes, &length));
    if (!length)
        return {};
    char *display = nm_utils_ssid_to_utf8(data, length);
    const QString result = fromNm(display);
    g_free(display);
    return result;
}

QString kindName(Kind kind)
{
    switch (kind) {
    case Kind::Wifi: return "Wi-Fi";
    case Kind::Ethernet: return "Ethernet";
    case Kind::Vpn: return "VPN";
    case Kind::Mobile: return "Mobile broadband";
    case Kind::Other: return "Network interface";
    }
    return {};
}

QString securityName(Security security)
{
    switch (security) {
    case Security::Open: return "Open network";
    case Security::Personal: return "WPA/WPA2 Personal";
    case Security::Sae: return "WPA3 Personal";
    case Security::Enterprise: return "WPA Enterprise";
    case Security::SuiteB: return "WPA3 Enterprise 192-bit";
    case Security::Owe: return "Enhanced Open";
    case Security::Legacy: return "Legacy security";
    }
    return {};
}

Kind connectionKind(const QString &type)
{
    if (type == NM_SETTING_WIRELESS_SETTING_NAME) return Kind::Wifi;
    if (type == NM_SETTING_WIRED_SETTING_NAME) return Kind::Ethernet;
    if (type == NM_SETTING_VPN_SETTING_NAME || type == NM_SETTING_WIREGUARD_SETTING_NAME) return Kind::Vpn;
    if (type == NM_SETTING_GSM_SETTING_NAME || type == NM_SETTING_CDMA_SETTING_NAME) return Kind::Mobile;
    return Kind::Other;
}

ConnectionPtr newProfile(const QString &name, const char *type)
{
    ConnectionPtr connection(nm_simple_connection_new());
    auto *setting = nm_setting_connection_new();
    char *uuid = nm_utils_uuid_generate();
    g_object_set(setting, NM_SETTING_CONNECTION_ID, name.toUtf8().constData(),
                 NM_SETTING_CONNECTION_TYPE, type, NM_SETTING_CONNECTION_UUID, uuid, nullptr);
    g_free(uuid);
    nm_connection_add_setting(connection.get(), setting);
    return connection;
}

void setWifiSecurity(NMConnection *connection, Security security, const QString &password)
{
    nm_connection_remove_setting(connection, NM_TYPE_SETTING_WIRELESS_SECURITY);
    const char *key = keyManagement(security);
    if (!key)
        return;
    auto *setting = nm_setting_wireless_security_new();
    g_object_set(setting, NM_SETTING_WIRELESS_SECURITY_KEY_MGMT, key, nullptr);
    if (!password.isEmpty()) {
        const char *property = security == Security::Legacy ? NM_SETTING_WIRELESS_SECURITY_WEP_KEY0
                                                            : NM_SETTING_WIRELESS_SECURITY_PSK;
        g_object_set(setting, property, password.toUtf8().constData(), nullptr);
    }
    nm_connection_add_setting(connection, setting);
}

Network::Network(QObject *parent) : QObject(parent)
{
    refreshTimer_.setSingleShot(true);
    refreshTimer_.setInterval(100);
    connect(&refreshTimer_, &QTimer::timeout, this, &Network::refresh);
    pollTimer_.setInterval(3000);
    connect(&pollTimer_, &QTimer::timeout, this, [this] {
        if (client_)
            refresh();
        else
            start();
    });
    const auto *dispatcher = QAbstractEventDispatcher::instance();
    if (!dispatcher || !QByteArray(dispatcher->metaObject()->className()).contains("Glib")) {
        auto *glibTimer = new QTimer(this);
        connect(glibTimer, &QTimer::timeout, this, [] {
            while (g_main_context_iteration(nullptr, FALSE)) {}
        });
        glibTimer->start(25);
    }
    QTimer::singleShot(0, this, &Network::start);
    pollTimer_.start();
}

Network::~Network()
{
    g_cancellable_cancel(cancel_.get());
    if (client_)
        g_signal_handlers_disconnect_by_data(client_.get(), this);
}

void Network::start()
{
    pollTimer_.stop();
    nm_client_new_async(cancel_.get(), complete, new Callback([self = QPointer(this)](GObject *, GAsyncResult *result) {
        GError *error = nullptr;
        GObjectPtr<NMClient> client(nm_client_new_finish(result, &error));
        if (self) {
            self->state_.error = error ? fromNm(error->message) : QString();
            self->client_ = std::move(client);
            if (self->client_) {
                g_signal_connect(self->client_.get(), "notify", G_CALLBACK(+[](GObject *, GParamSpec *, gpointer data) {
                    static_cast<Network *>(data)->scheduleRefresh();
                }), self.data());
            }
            self->refresh();
            self->pollTimer_.start();
        }
        g_clear_error(&error);
    }));
}

void Network::scheduleRefresh() { refreshTimer_.start(); }

void Network::refresh()
{
    NetworkState next;
    next.loading = false;
    next.error = state_.error;
    next.scanning = state_.scanning;
    auto *client = client_.get();
    if (!client || !nm_client_get_nm_running(client)) {
        state_ = std::move(next);
        Q_EMIT changed();
        return;
    }

    next.running = true;
    next.networking = nm_client_networking_get_enabled(client);
    next.wifi = nm_client_wireless_get_enabled(client);
    next.wifiHardware = nm_client_wireless_hardware_get_enabled(client);
    next.mobile = nm_client_wwan_get_enabled(client);
    next.mobileHardware = nm_client_wwan_hardware_get_enabled(client);
    next.version = fromNm(nm_client_get_version(client));
    next.connectivity = nm_client_get_connectivity(client);
    next.portalUrl = fromNm(nm_client_connectivity_check_get_uri(client));

    const auto profiles = objects<NMRemoteConnection>(nm_client_get_connections(client));
    const auto active = objects<NMActiveConnection>(nm_client_get_active_connections(client));
    const auto devices = objects<NMDevice>(nm_client_get_devices(client));
    QHash<QString, Entry> activeByUuid;
    QHash<QString, Entry> activeByDevice;
    auto *primary = nm_client_get_primary_connection(client);

    for (auto *connection : active) {
        const auto status = nm_active_connection_get_state(connection);
        if (status != NM_ACTIVE_CONNECTION_STATE_ACTIVATED && status != NM_ACTIVE_CONNECTION_STATE_ACTIVATING)
            continue;
        Entry entry;
        entry.activePath = fromNm(nm_object_get_path(NM_OBJECT(connection)));
        entry.key = "active:" + entry.activePath;
        entry.uuid = fromNm(nm_active_connection_get_uuid(connection));
        entry.name = fromNm(nm_active_connection_get_id(connection));
        entry.kind = connectionKind(fromNm(nm_active_connection_get_connection_type(connection)));
        entry.active = status == NM_ACTIVE_CONNECTION_STATE_ACTIVATED;
        entry.connecting = status == NM_ACTIVE_CONNECTION_STATE_ACTIVATING;
        if (entry.kind == Kind::Wifi)
            entry.accessPoint = fromNm(nm_active_connection_get_specific_object_path(connection));
        entry.description = kindName(entry.kind);

        const auto members = objects<NMDevice>(nm_active_connection_get_devices(connection));
        QStringList interfaces;
        for (auto *member : members)
            interfaces.append(fromNm(nm_device_get_iface(member)));
        entry.interfaceName = interfaces.join(", ");
        if (!members.isEmpty()) {
            auto *member = members.front();
            if (entry.kind != Kind::Vpn)
                entry.device = fromNm(nm_object_get_path(NM_OBJECT(member)));
            detail(entry, "Hardware address", fromNm(nm_device_get_hw_address(member)));
            if (NM_IS_DEVICE_WIFI(member)) {
                if (auto *ap = nm_device_wifi_get_active_access_point(NM_DEVICE_WIFI(member)); ap && nm_access_point_get_ssid(ap)) {
                    const auto accessPoint = fromAccessPoint(NM_DEVICE_WIFI(member), ap);
                    entry.signal = accessPoint.signal;
                    entry.security = accessPoint.security;
                    if (!entry.connecting || entry.accessPoint.isEmpty())
                        entry.accessPoint = accessPoint.accessPoint;
                    entry.details.append(accessPoint.details);
                    const auto speed = nm_device_wifi_get_bitrate(NM_DEVICE_WIFI(member));
                    if (speed)
                        detail(entry, "Link speed", QStringLiteral("%1 Mb/s").arg(speed / 1000.0));
                }
            } else if (NM_IS_DEVICE_ETHERNET(member)) {
                const auto speed = nm_device_ethernet_get_speed(NM_DEVICE_ETHERNET(member));
                if (speed)
                    detail(entry, "Link speed", QStringLiteral("%1 Mb/s").arg(speed));
            }
        }
        ipDetails(entry, nm_active_connection_get_ip4_config(connection), "IPv4");
        ipDetails(entry, nm_active_connection_get_ip6_config(connection), "IPv6");
        if (connection == primary || (next.primaryKey.isEmpty() && entry.active && nm_active_connection_get_default(connection)))
            next.primaryKey = entry.key;
        next.active.append(entry);
        activeByUuid.insert(entry.uuid, entry);
        if (entry.kind != Kind::Vpn) {
            for (auto *member : members)
                activeByDevice.insert(fromNm(nm_object_get_path(NM_OBJECT(member))), entry);
        }
    }

    for (auto *connection : profiles) {
        if (!nm_remote_connection_get_visible(connection))
            continue;
        auto *settings = NM_CONNECTION(connection);
        Entry entry = fromProfile(settings);
        if (activeByUuid.contains(entry.uuid)) {
            const auto &status = activeByUuid[entry.uuid];
            entry.active = status.active;
            entry.connecting = status.connecting;
            entry.activePath = status.activePath;
            entry.signal = status.signal;
            entry.details.append(status.details);
        }
        next.profiles.append(entry);
    }

    QHash<QString, qsizetype> accessPoints;
    for (auto *member : devices) {
        if (nm_device_get_device_type(member) == NM_DEVICE_TYPE_LOOPBACK)
            continue;
        Entry entry;
        entry.device = fromNm(nm_object_get_path(NM_OBJECT(member)));
        entry.key = "device:" + entry.device;
        entry.interfaceName = fromNm(nm_device_get_iface(member));
        entry.name = entry.interfaceName;
        entry.kind = deviceKind(member);
        entry.available = nm_device_get_state(member) >= NM_DEVICE_STATE_DISCONNECTED;
        entry.description = kindName(entry.kind) + "  ·  " + deviceState(member);
        if (auto item = activeByDevice.constFind(entry.device); item != activeByDevice.cend()) {
            const QString key = entry.key;
            entry = *item;
            entry.key = key;
            entry.device = fromNm(nm_object_get_path(NM_OBJECT(member)));
        } else {
            detail(entry, "Hardware address", fromNm(nm_device_get_hw_address(member)));
            detail(entry, "Driver", fromNm(nm_device_get_driver(member)));
            const auto candidates = objects<NMRemoteConnection>(nm_device_get_available_connections(member));
            if (!candidates.isEmpty())
                entry.uuid = fromNm(nm_connection_get_uuid(NM_CONNECTION(candidates.front())));
        }
        if (NM_IS_DEVICE_WIFI(member))
            entry.hotspotCapable = (nm_device_wifi_get_capabilities(NM_DEVICE_WIFI(member)) & NM_WIFI_DEVICE_CAP_AP) != 0;
        next.devices.append(entry);

        if (NM_IS_DEVICE_MODEM(member))
            next.mobileAvailable = true;
        if (!NM_IS_DEVICE_WIFI(member))
            continue;
        next.wifiAvailable = true;
        if (!next.wifi || !next.networking)
            continue;
        auto *wifi = NM_DEVICE_WIFI(member);
        for (auto *ap : objects<NMAccessPoint>(nm_device_wifi_get_access_points(wifi))) {
            auto *ssid = nm_access_point_get_ssid(ap);
            if (!ssid || !g_bytes_get_size(ssid))
                continue;
            Entry candidate = fromAccessPoint(wifi, ap);
            if (auto item = activeByDevice.constFind(candidate.device);
                item != activeByDevice.cend() && item->accessPoint == candidate.accessPoint) {
                candidate.active = item->active;
                candidate.connecting = item->connecting;
                candidate.activePath = item->activePath;
                candidate.uuid = item->uuid;
                candidate.details = item->details;
            } else {
                for (auto *connection : profiles) {
                    if (nm_remote_connection_get_visible(connection)
                        && nm_device_connection_valid(member, NM_CONNECTION(connection))
                        && nm_access_point_connection_valid(ap, NM_CONNECTION(connection))) {
                        candidate.uuid = fromNm(nm_connection_get_uuid(NM_CONNECTION(connection)));
                        break;
                    }
                }
            }
            auto existing = accessPoints.constFind(candidate.key);
            if (existing == accessPoints.cend()) {
                accessPoints.insert(candidate.key, next.nearby.size());
                next.nearby.append(candidate);
            } else {
                auto &previous = next.nearby[*existing];
                if (candidate.active || (!previous.active && candidate.signal > previous.signal))
                    previous = candidate;
            }
        }
    }

    std::ranges::stable_sort(next.nearby, [](const Entry &a, const Entry &b) {
        if (a.active != b.active) return a.active;
        if (a.connecting != b.connecting) return a.connecting;
        return a.signal != b.signal ? a.signal > b.signal : a.name.localeAwareCompare(b.name) < 0;
    });
    std::ranges::sort(next.profiles, [](const Entry &a, const Entry &b) {
        return a.name.localeAwareCompare(b.name) < 0;
    });
    state_ = std::move(next);
    Q_EMIT changed();
}

NMRemoteConnection *Network::remote(const QString &uuid) const
{
    return client_ && !uuid.isEmpty()
        ? nm_client_get_connection_by_uuid(client_.get(), uuid.toUtf8().constData()) : nullptr;
}

NMDevice *Network::device(const QString &path) const
{
    return client_ && !path.isEmpty()
        ? nm_client_get_device_by_path(client_.get(), path.toUtf8().constData()) : nullptr;
}

ConnectionPtr Network::profile(const QString &uuid) const
{
    auto *connection = remote(uuid);
    return ConnectionPtr(connection ? nm_simple_connection_new_clone(NM_CONNECTION(connection)) : nullptr);
}

void Network::finish(const QString &action, GError *error)
{
    if (error)
        Q_EMIT notice(action + ": " + fromNm(error->message), true);
    else if (!action.isEmpty())
        Q_EMIT notice(action, false);
    scheduleRefresh();
}

void Network::setSwitch(const char *property, bool enabled)
{
    if (!state_.running)
        return;
    if (qstrcmp(property, "NetworkingEnabled") == 0) {
        nm_client_dbus_call(client_.get(), NM_DBUS_PATH, NM_DBUS_INTERFACE, "Enable",
            g_variant_new("(b)", gboolean(enabled)), G_VARIANT_TYPE_UNIT, 10000, cancel_.get(), complete,
            new Callback([self = QPointer(this)](GObject *source, GAsyncResult *result) {
                g_autoptr(GError) error = nullptr;
                g_autoptr(GVariant) response = nm_client_dbus_call_finish(NM_CLIENT(source), result, &error);
                if (self) self->finish(error ? "Could not change networking" : "", error);
            }));
        return;
    }
    nm_client_dbus_set_property(client_.get(), NM_DBUS_PATH, NM_DBUS_INTERFACE, property,
        g_variant_new_boolean(enabled), 10000, cancel_.get(), complete,
        new Callback([self = QPointer(this)](GObject *source, GAsyncResult *result) {
            g_autoptr(GError) error = nullptr;
            nm_client_dbus_set_property_finish(NM_CLIENT(source), result, &error);
            if (self) self->finish(error ? "Could not change the network setting" : "", error);
        }));
}

void Network::scan()
{
    if (state_.scanning || !state_.wifi || !state_.networking)
        return;
    if (!client_)
        return;
    QVector<NMDeviceWifi *> devices;
    for (auto *member : objects<NMDevice>(nm_client_get_devices(client_.get()))) {
        if (NM_IS_DEVICE_WIFI(member) && nm_device_get_state(member) >= NM_DEVICE_STATE_DISCONNECTED)
            devices.append(NM_DEVICE_WIFI(member));
    }
    if (devices.isEmpty()) {
        Q_EMIT notice("No Wi-Fi adapter is ready to scan.", true);
        return;
    }
    struct ScanResult {
        qsizetype remaining;
        bool accepted = false;
        QString error;
    };
    auto scan = std::make_shared<ScanResult>();
    scan->remaining = devices.size();
    state_.scanning = true;
    Q_EMIT changed();
    for (auto *wifi : devices) {
        nm_device_wifi_request_scan_async(wifi, cancel_.get(), complete,
            new Callback([self = QPointer(this), scan](GObject *source, GAsyncResult *result) {
                g_autoptr(GError) error = nullptr;
                if (nm_device_wifi_request_scan_finish(NM_DEVICE_WIFI(source), result, &error))
                    scan->accepted = true;
                else if (error)
                    scan->error = fromNm(error->message);
                if (--scan->remaining || !self)
                    return;
                if (!scan->accepted) {
                    self->state_.scanning = false;
                    Q_EMIT self->notice("Could not scan: " + scan->error, true);
                    self->refresh();
                    return;
                }
                QTimer::singleShot(2500, self, [self] {
                    self->state_.scanning = false;
                    self->refresh();
                });
            }));
    }
}

void Network::watchActivation(NMActiveConnection *active)
{
    // The start request can succeed before association, authentication or DHCP completes.
    auto stateChanged = +[](NMActiveConnection *connection, guint state, guint reason, gpointer data) {
        auto self = *static_cast<QPointer<Network> *>(data);
        if (!self)
            return;
        if (state == NM_ACTIVE_CONNECTION_STATE_DEACTIVATED
            && reason != NM_ACTIVE_CONNECTION_STATE_REASON_USER_DISCONNECTED
            && reason != NM_ACTIVE_CONNECTION_STATE_REASON_NONE) {
            Q_EMIT self->notice(fromNm(nm_active_connection_get_id(connection)) + ": " + activationFailure(reason), true);
        }
        if (state == NM_ACTIVE_CONNECTION_STATE_ACTIVATED)
            Q_EMIT self->notice("Connected to " + fromNm(nm_active_connection_get_id(connection)), false);
        self->scheduleRefresh();
        if (state == NM_ACTIVE_CONNECTION_STATE_ACTIVATED || state == NM_ACTIVE_CONNECTION_STATE_DEACTIVATED)
            g_signal_handlers_disconnect_by_data(connection, data);
    };
    if (nm_active_connection_get_state(active) == NM_ACTIVE_CONNECTION_STATE_ACTIVATING) {
        g_signal_connect_data(active, "state-changed", G_CALLBACK(stateChanged), new QPointer(this),
            +[](gpointer data, GClosure *) { delete static_cast<QPointer<Network> *>(data); }, G_CONNECT_DEFAULT);
    } else if (nm_active_connection_get_state(active) == NM_ACTIVE_CONNECTION_STATE_ACTIVATED) {
        Q_EMIT notice("Connected to " + fromNm(nm_active_connection_get_id(active)), false);
    } else if (nm_active_connection_get_state(active) == NM_ACTIVE_CONNECTION_STATE_DEACTIVATED) {
        Q_EMIT notice("NetworkManager could not establish the connection.", true);
    }
}

void Network::activate(const Entry &entry, NMConnection *draft, bool remember)
{
    if (!state_.running)
        return;

    auto *member = device(entry.device);
    if (!entry.device.isEmpty() && !member) {
        Q_EMIT notice("This adapter is no longer available.", true);
        return;
    }
    const auto accessPoint = entry.accessPoint.toUtf8();
    if (draft) {
        GVariantBuilder options;
        g_variant_builder_init(&options, G_VARIANT_TYPE_VARDICT);
        g_variant_builder_add(&options, "{sv}", "persist", g_variant_new_string(remember ? "disk" : "volatile"));
        nm_client_add_and_activate_connection2(client_.get(), draft, member,
            accessPoint.isEmpty() ? nullptr : accessPoint.constData(), g_variant_builder_end(&options),
            cancel_.get(), complete, new Callback([self = QPointer(this)](GObject *source, GAsyncResult *result) {
                g_autoptr(GError) error = nullptr;
                GObjectPtr<NMActiveConnection> active(nm_client_add_and_activate_connection2_finish(NM_CLIENT(source), result, nullptr, &error));
                if (self) {
                    if (active) self->watchActivation(active.get());
                    self->finish(error ? "Could not connect" : "", error);
                }
            }));
        return;
    }

    auto *saved = remote(entry.uuid);
    if (!saved && (!member || !entry.uuid.isEmpty())) {
        Q_EMIT notice("This profile is no longer available.", true);
        return;
    }
    nm_client_activate_connection_async(client_.get(), saved ? NM_CONNECTION(saved) : nullptr, member,
        accessPoint.isEmpty() ? nullptr : accessPoint.constData(), cancel_.get(), complete,
        new Callback([self = QPointer(this)](GObject *source, GAsyncResult *result) {
            g_autoptr(GError) error = nullptr;
            GObjectPtr<NMActiveConnection> active(nm_client_activate_connection_finish(NM_CLIENT(source), result, &error));
            if (self) {
                if (active) self->watchActivation(active.get());
                self->finish(error ? "Could not connect" : "", error);
            }
        }));
}

void Network::disconnect(const Entry &entry)
{
    if (!client_)
        return;
    for (auto *active : objects<NMActiveConnection>(nm_client_get_active_connections(client_.get()))) {
        if (fromNm(nm_object_get_path(NM_OBJECT(active))) != entry.activePath)
            continue;
        nm_client_deactivate_connection_async(client_.get(), active, cancel_.get(), complete,
            new Callback([self = QPointer(this)](GObject *source, GAsyncResult *result) {
                g_autoptr(GError) error = nullptr;
                nm_client_deactivate_connection_finish(NM_CLIENT(source), result, &error);
                if (self) self->finish(error ? "Could not disconnect" : "Connection stopped", error);
            }));
        return;
    }
    scheduleRefresh();
}

quint64 Network::profileVersion(const QString &uuid) const
{
    auto *saved = remote(uuid);
    return saved ? nm_remote_connection_get_version_id(saved) : 0;
}

void Network::update(NMRemoteConnection *saved, NMConnection *connection, quint64 version)
{
    g_autoptr(GVariant) settings = g_variant_ref_sink(nm_connection_to_dbus(connection, NM_CONNECTION_SERIALIZE_ALL));
    GVariantBuilder args;
    g_variant_builder_init(&args, G_VARIANT_TYPE_VARDICT);
    if (version)
        g_variant_builder_add(&args, "{sv}", "version-id", g_variant_new_uint64(version));
    nm_remote_connection_update2(saved, settings, NM_SETTINGS_UPDATE2_FLAG_TO_DISK, g_variant_builder_end(&args),
        cancel_.get(), complete, new Callback([self = QPointer(this)](GObject *source, GAsyncResult *result) {
            g_autoptr(GError) error = nullptr;
            g_autoptr(GVariant) response = nm_remote_connection_update2_finish(NM_REMOTE_CONNECTION(source), result, &error);
            if (self) self->finish(error ? "Could not update the profile" : "Profile updated", error);
        }));
}

void Network::save(NMConnection *connection, const QString &originalUuid, quint64 originalVersion)
{
    if (!state_.running)
        return;
    if (originalUuid.isEmpty()) {
        nm_client_add_connection_async(client_.get(), connection, true, cancel_.get(), complete,
            new Callback([self = QPointer(this)](GObject *source, GAsyncResult *result) {
                g_autoptr(GError) error = nullptr;
                GObjectPtr<NMRemoteConnection> saved(nm_client_add_connection_finish(NM_CLIENT(source), result, &error));
                if (self) self->finish(error ? "Could not save the profile" : "Profile saved", error);
            }));
    } else if (auto *saved = remote(originalUuid)) {
        // When an update supplies any new secrets, NetworkManager expects the
        // other stored secrets in the same update. Fetch them only in that case.
        g_autoptr(GVariant) secrets = nm_connection_to_dbus(connection, NM_CONNECTION_SERIALIZE_WITH_SECRETS);
        const auto existing = NM_CONNECTION(saved);
        const char *requested = nullptr;
        bool suppliesSecrets = false;
        if (secrets) {
            GVariantIter iterator;
            g_variant_iter_init(&iterator, secrets);
            const char *name;
            GVariant *properties;
            while (g_variant_iter_next(&iterator, "{&s@a{sv}}", &name, &properties)) {
                g_autoptr(GVariant) fields = properties;
                if (!g_variant_n_children(fields))
                    continue;
                suppliesSecrets = true;
                if (nm_connection_get_setting_by_name(existing, name)) {
                    requested = name;
                    break;
                }
            }
        }
        if (!suppliesSecrets) {
            update(saved, connection, originalVersion);
            return;
        }
        if (!requested) {
            // A credential was added to a previously absent setting.
            auto *connectionSetting = nm_connection_get_setting_connection(existing);
            requested = nm_setting_connection_get_connection_type(connectionSetting);
        }

        std::shared_ptr<NMConnection> draft(nm_simple_connection_new_clone(connection), g_object_unref);
        nm_remote_connection_get_secrets_async(saved, requested, cancel_.get(), complete,
            new Callback([self = QPointer(this), draft, originalVersion](GObject *source, GAsyncResult *result) {
                g_autoptr(GError) error = nullptr;
                auto *target = NM_REMOTE_CONNECTION(source);
                g_autoptr(GVariant) stored = nm_remote_connection_get_secrets_finish(target, result, &error);
                if (!self)
                    return;
                if (error) {
                    self->finish("Could not preserve the saved credentials", error);
                    return;
                }
                g_autoptr(GVariant) replacements = nm_connection_to_dbus(draft.get(), NM_CONNECTION_SERIALIZE_WITH_SECRETS);
                if (stored) {
                    GVariantIter iterator;
                    g_variant_iter_init(&iterator, stored);
                    const char *name;
                    GVariant *items;
                    while (g_variant_iter_next(&iterator, "{&s@a{sv}}", &name, &items)) {
                        g_autoptr(GVariant) fields = items;
                        if (!nm_connection_get_setting_by_name(draft.get(), name))
                            continue;
                        if (qstrcmp(name, NM_SETTING_WIRELESS_SECURITY_SETTING_NAME) == 0) {
                            auto *old = nm_connection_get_setting_wireless_security(NM_CONNECTION(target));
                            auto *changed = nm_connection_get_setting_wireless_security(draft.get());
                            if (!old || qstrcmp(nm_setting_wireless_security_get_key_mgmt(old),
                                    nm_setting_wireless_security_get_key_mgmt(changed)) != 0)
                                continue;
                        }
                        if (!nm_connection_update_secrets(draft.get(), name, fields, &error)) {
                            self->finish("Could not preserve the saved credentials", error);
                            return;
                        }
                    }
                }
                if (replacements && !nm_connection_update_secrets(draft.get(), nullptr, replacements, &error)) {
                    self->finish("Could not apply the updated credentials", error);
                    return;
                }
                self->update(target, draft.get(), originalVersion);
            }));
    } else {
        Q_EMIT notice("This profile is no longer available.", true);
    }
}

void Network::remove(const QString &uuid)
{
    if (auto *connection = remote(uuid)) {
        nm_remote_connection_delete_async(connection, cancel_.get(), complete,
            new Callback([self = QPointer(this)](GObject *source, GAsyncResult *result) {
                g_autoptr(GError) error = nullptr;
                nm_remote_connection_delete_finish(NM_REMOTE_CONNECTION(source), result, &error);
                if (self) self->finish(error ? "Could not remove the profile" : "Profile removed", error);
            }));
    }
}

void Network::importProfile(const QString &filename)
{
    const QString suffix = QFileInfo(filename).suffix().toLower();
    if (suffix == "conf") {
        g_autoptr(GError) error = nullptr;
        ConnectionPtr draft(nm_conn_wireguard_import(QFile::encodeName(filename).constData(), &error));
        if (!draft) {
            finish("Could not import the WireGuard profile", error);
            return;
        }
        auto *setting = nm_connection_get_setting_connection(draft.get());
        g_object_set(setting, NM_SETTING_CONNECTION_AUTOCONNECT, FALSE, nullptr);
        save(draft.get(), {});
        return;
    }
    if (suffix == "ovpn") {
        auto *process = new QProcess(this);
        process->setProgram("nmcli");
        process->setArguments({"connection", "import", "type", "openvpn", "file", filename});
        connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) {
                Q_EMIT notice("Could not start nmcli to import the VPN profile.", true);
                process->deleteLater();
            }
        });
        connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, process](int code, QProcess::ExitStatus status) {
                const bool failed = code != 0 || status != QProcess::NormalExit;
                const QString message = QString::fromLocal8Bit(process->readAllStandardError()).trimmed();
                Q_EMIT notice(failed ? (message.isEmpty() ? "VPN import failed." : message) : "VPN profile imported", failed);
                process->deleteLater();
                scheduleRefresh();
            });
        process->start();
        return;
    }

    g_autoptr(GError) error = nullptr;
    g_autoptr(GKeyFile) keyfile = g_key_file_new();
    if (!g_key_file_load_from_file(keyfile, QFile::encodeName(filename).constData(), G_KEY_FILE_NONE, &error)) {
        finish("Could not read the profile", error);
        return;
    }
    const auto directory = QFile::encodeName(QFileInfo(filename).absolutePath());
    ConnectionPtr draft(nm_keyfile_read(keyfile, directory.constData(), NM_KEYFILE_HANDLER_FLAGS_NONE, nullptr, nullptr, &error));
    if (!draft || !nm_connection_normalize(draft.get(), nullptr, nullptr, &error)) {
        finish("Invalid NetworkManager profile", error);
        return;
    }
    auto *setting = nm_connection_get_setting_connection(draft.get());
    g_autofree char *uuid = nm_utils_uuid_generate();
    g_object_set(setting, NM_SETTING_CONNECTION_UUID, uuid, NM_SETTING_CONNECTION_AUTOCONNECT, FALSE, nullptr);
    save(draft.get(), {});
}

struct Network::ProfileExport {
    ConnectionPtr draft;
    QString filename;
    QList<QByteArray> secretSettings;
};

void Network::exportProfile(const QString &uuid, const QString &filename)
{
    auto *saved = remote(uuid);
    if (!saved || !nm_remote_connection_get_visible(saved)) {
        Q_EMIT notice("This profile is no longer available.", true);
        return;
    }

    auto exporting = std::make_shared<ProfileExport>();
    exporting->draft.reset(nm_simple_connection_new_clone(NM_CONNECTION(saved)));
    exporting->filename = filename;
    guint count = 0;
    g_autofree NMSetting **settings = nm_connection_get_settings(exporting->draft.get(), &count);
    for (guint index = 0; index < count; ++index) {
        bool hasSecrets = NM_IS_SETTING_VPN(settings[index]) || NM_IS_SETTING_WIREGUARD(settings[index]);
        nm_setting_enumerate_values(settings[index],
            +[](NMSetting *, const char *, const GValue *, GParamFlags flags, gpointer data) {
                if (flags & NM_SETTING_PARAM_SECRET)
                    *static_cast<bool *>(data) = true;
            }, &hasSecrets);
        if (hasSecrets)
            exporting->secretSettings.append(nm_setting_get_name(settings[index]));
    }
    fetchExportSecrets(saved, exporting);
}

void Network::fetchExportSecrets(NMRemoteConnection *saved, const std::shared_ptr<ProfileExport> &exporting)
{
    if (exporting->secretSettings.isEmpty()) {
        writeProfileExport(*exporting);
        return;
    }

    const auto setting = exporting->secretSettings.takeFirst();
    nm_remote_connection_get_secrets_async(saved, setting.constData(), cancel_.get(), complete,
        new Callback([self = QPointer(this), exporting, setting](GObject *source, GAsyncResult *result) {
            g_autoptr(GError) error = nullptr;
            auto *saved = NM_REMOTE_CONNECTION(source);
            g_autoptr(GVariant) secrets = nm_remote_connection_get_secrets_finish(saved, result, &error);
            if (!self)
                return;
            if (error
                && !g_error_matches(error, NM_AGENT_MANAGER_ERROR, NM_AGENT_MANAGER_ERROR_NO_SECRETS)
                && !g_error_matches(error, NM_SECRET_AGENT_ERROR, NM_SECRET_AGENT_ERROR_NO_SECRETS)) {
                self->finish("Could not retrieve saved credentials", error);
                return;
            }
            g_autoptr(GVariant) fields = secrets
                ? g_variant_lookup_value(secrets, setting.constData(), G_VARIANT_TYPE_VARDICT)
                : nullptr;
            if (fields && !nm_connection_update_secrets(exporting->draft.get(), setting.constData(), fields, &error)) {
                self->finish("Could not include saved credentials", error);
                return;
            }
            self->fetchExportSecrets(saved, exporting);
        }));
}

void Network::writeProfileExport(const ProfileExport &exporting)
{
    auto *draft = exporting.draft.get();
    // The keyfile writer only writes secrets marked for system storage.
    // Keep these changes on the export copy so the live profile keeps its flags.
    QList<QPair<NMSetting *, QByteArray>> flaggedSecrets;
    nm_connection_clear_secrets_with_flags(draft,
        +[](NMSetting *setting, const char *name, NMSettingSecretFlags flags, gpointer data) -> gboolean {
            if (flags != NM_SETTING_SECRET_FLAG_NONE)
                static_cast<decltype(flaggedSecrets) *>(data)->emplaceBack(setting, name);
            return FALSE;
        }, &flaggedSecrets);

    g_autoptr(GError) error = nullptr;
    for (const auto &[setting, name] : flaggedSecrets) {
        if (!nm_setting_set_secret_flags(setting, name.constData(), NM_SETTING_SECRET_FLAG_NONE, &error)) {
            finish("Could not include saved credentials", error);
            return;
        }
    }
    g_autoptr(GKeyFile) keyfile = nm_keyfile_write(draft, NM_KEYFILE_HANDLER_FLAGS_NONE, nullptr, nullptr, &error);
    if (!keyfile) {
        finish("Could not export the profile", error);
        return;
    }
    gsize length = 0;
    g_autofree char *data = g_key_file_to_data(keyfile, &length, &error);
    if (!data) {
        finish("Could not export the profile", error);
        return;
    }
    QSaveFile file(exporting.filename);
    file.setDirectWriteFallback(false);
    if (!file.open(QIODevice::WriteOnly) || !file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        || file.write(data, static_cast<qint64>(length)) != static_cast<qint64>(length) || !file.commit()) {
        Q_EMIT notice("Could not write the profile: " + file.errorString(), true);
        return;
    }
    Q_EMIT notice("Profile exported", false);
}
