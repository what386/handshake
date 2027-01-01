#include "editor.h"
#include "visuals.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHostAddress>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSet>
#include <QSpinBox>
#include <QVBoxLayout>
#include <vector>

namespace {
QLineEdit *textField(const QString &value = {},
                     const QString &placeholder = {}) {
  auto *field = new QLineEdit(value);
  field->setPlaceholderText(placeholder);
  return field;
}

QLineEdit *secretField(const QString &placeholder = {}) {
  auto *field = textField({}, placeholder);
  field->setEchoMode(QLineEdit::Password);
  return field;
}

QFormLayout *tab(QTabWidget *tabs, const QString &title) {
  auto *scroll = new QScrollArea;
  scroll->setFrameShape(QFrame::NoFrame);
  scroll->setWidgetResizable(true);
  auto *panel = new QWidget;
  auto *form = new QFormLayout(panel);
  form->setContentsMargins(16, 18, 16, 12);
  form->setVerticalSpacing(12);
  form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
  scroll->setWidget(panel);
  tabs->addTab(scroll, title);
  return form;
}

QLineEdit *fileField(QFormLayout *form, const QString &label,
                     const QString &value) {
  auto *field = textField(value);
  auto *browse = new QPushButton("Browse…");
  auto *container = new QWidget;
  auto *row = new QHBoxLayout(container);
  row->setContentsMargins(0, 0, 0, 0);
  row->addWidget(field, 1);
  row->addWidget(browse);
  form->addRow(label, container);
  QObject::connect(browse, &QPushButton::clicked, field, [field, label] {
    const QString path =
        QFileDialog::getOpenFileName(field, label, field->text());
    if (!path.isEmpty())
      field->setText(path);
  });
  return field;
}

void labelRole(QLabel *label, const char *role) {
  label->setProperty("role", role);
  label->setTextFormat(Qt::PlainText);
  label->setWordWrap(true);
}

QStringList splitFields(const QString &value) {
  return value.split(QRegularExpression("[,\\s]+"), Qt::SkipEmptyParts);
}

QStringList splitLines(const QString &value) {
  QStringList lines;
  for (const auto &line : value.split('\n')) {
    if (!line.trimmed().isEmpty())
      lines.append(line.trimmed());
  }
  return lines;
}

bool addressParts(const QString &value, int family, QHostAddress &address,
                  int &prefix) {
  auto pieces = value.split('/');
  if (pieces.size() != 2 || !address.setAddress(pieces[0]))
    return false;
  bool ok = false;
  prefix = pieces[1].toInt(&ok);
  const int maximum = family == AF_INET ? 32 : 128;
  const auto protocol = family == AF_INET ? QAbstractSocket::IPv4Protocol
                                          : QAbstractSocket::IPv6Protocol;
  return ok && prefix >= 0 && prefix <= maximum &&
         address.protocol() == protocol;
}

bool validWifiPassword(Security security, const QString &password) {
  const auto bytes = password.toUtf8();
  if (security == Security::Personal) {
    static const QRegularExpression hex("^[0-9a-fA-F]{64}$");
    return (bytes.size() >= 8 && bytes.size() <= 63) ||
           hex.match(password).hasMatch();
  }
  return security != Security::Sae || (!bytes.isEmpty() && bytes.size() <= 63);
}

Security profileSecurity(NMSettingWirelessSecurity *setting) {
  if (!setting)
    return Security::Open;
  const QString key =
      fromNm(nm_setting_wireless_security_get_key_mgmt(setting));
  if (key == "wpa-psk")
    return Security::Personal;
  if (key == "sae")
    return Security::Sae;
  if (key == "wpa-eap")
    return Security::Enterprise;
  if (key == "wpa-eap-suite-b-192")
    return Security::SuiteB;
  if (key == "owe")
    return Security::Owe;
  return Security::Legacy;
}

bool enterprise(Security security) {
  return security == Security::Enterprise || security == Security::SuiteB;
}

QString nullableProperty(GObject *object, const char *property) {
  g_autofree char *value = nullptr;
  g_object_get(object, property, &value, nullptr);
  return fromNm(value);
}

void stringProperty(GObject *object, const char *property,
                    const QString &value) {
  const auto utf8 = value.toUtf8();
  g_object_set(object, property, value.isEmpty() ? nullptr : utf8.constData(),
               nullptr);
}
} // namespace

ConnectionPtr wirelessProfile(const QByteArray &ssid, Security security,
                              bool hidden, bool hotspot) {
  g_autoptr(GBytes) bytes = g_bytes_new(ssid.constData(), ssid.size());
  auto profile =
      newProfile(ssid.isEmpty() ? "Wi-Fi connection" : ssidName(bytes),
                 NM_SETTING_WIRELESS_SETTING_NAME);
  auto *wifi = nm_setting_wireless_new();
  g_object_set(wifi, NM_SETTING_WIRELESS_MODE,
               hotspot ? "ap" : "infrastructure", NM_SETTING_WIRELESS_HIDDEN,
               gboolean(hidden), nullptr);
  if (!ssid.isEmpty())
    g_object_set(wifi, NM_SETTING_WIRELESS_SSID, bytes, nullptr);
  nm_connection_add_setting(profile.get(), wifi);
  setWifiSecurity(profile.get(), security, {});
  if (hotspot) {
    auto *ipv4 = nm_setting_ip4_config_new();
    auto *ipv6 = nm_setting_ip6_config_new();
    g_object_set(ipv4, NM_SETTING_IP_CONFIG_METHOD, "shared", nullptr);
    g_object_set(ipv6, NM_SETTING_IP_CONFIG_METHOD, "disabled", nullptr);
    g_object_set(nm_connection_get_setting_connection(profile.get()),
                 NM_SETTING_CONNECTION_AUTOCONNECT, FALSE, nullptr);
    nm_connection_add_setting(profile.get(), ipv4);
    nm_connection_add_setting(profile.get(), ipv6);
  }
  return profile;
}

ConnectionPtr basicProfile(Kind kind) {
  if (kind == Kind::Wifi)
    return wirelessProfile({}, Security::Personal, false, false);
  if (kind == Kind::Mobile) {
    auto profile = newProfile("Mobile broadband", NM_SETTING_GSM_SETTING_NAME);
    auto *gsm = nm_setting_gsm_new();
    g_object_set(gsm, NM_SETTING_GSM_AUTO_CONFIG, TRUE, nullptr);
    nm_connection_add_setting(profile.get(), gsm);
    return profile;
  }
  auto profile = newProfile("Wired connection", NM_SETTING_WIRED_SETTING_NAME);
  nm_connection_add_setting(profile.get(), nm_setting_wired_new());
  return profile;
}

ProfileEditor::ProfileEditor(ConnectionPtr connection, QString title,
                             QString action, bool showRemember, QWidget *parent)
    : QDialog(parent), connection_(std::move(connection)),
      tabs_(new QTabWidget), error_(new QLabel) {
  setWindowTitle(title);
  setMinimumSize(490, 430);
  resize(560, 535);
  auto *layout = new QVBoxLayout(this);
  layout->setContentsMargins(22, 20, 22, 20);
  layout->setSpacing(14);
  auto *heading = new QLabel(title);
  labelRole(heading, "dialogHeading");
  layout->addWidget(heading);
  layout->addWidget(tabs_, 1);
  labelRole(error_, "error");
  error_->hide();
  layout->addWidget(error_);
  if (showRemember) {
    remember_ = new QCheckBox("Save this connection");
    remember_->setChecked(true);
    layout->addWidget(remember_);
  }
  auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
  buttons->button(QDialogButtonBox::Cancel)->setIcon(QIcon());
  auto *save = buttons->addButton(action, QDialogButtonBox::AcceptRole);
  save->setProperty("role", "primary");
  save->setDefault(true);
  layout->addWidget(buttons);
  connect(buttons, &QDialogButtonBox::accepted, this, &ProfileEditor::commit);
  connect(buttons, &QDialogButtonBox::rejected, this, &ProfileEditor::reject);

  addIdentity();
  if (nm_connection_get_setting_wireless(connection_.get()))
    addWifi();
  if (nm_connection_get_setting_wired(connection_.get()) ||
      nm_connection_get_setting_wireless(connection_.get()))
    addLink();
  if (nm_connection_get_setting_gsm(connection_.get()))
    addMobile();
  if (nm_connection_get_setting_vpn(connection_.get()))
    addVpn();
  if (nm_connection_get_setting(connection_.get(), NM_TYPE_SETTING_WIREGUARD))
    addWireGuard();
  addIp(AF_INET);
  addIp(AF_INET6);
}

bool ProfileEditor::remember() const {
  return !remember_ || remember_->isChecked();
}

void ProfileEditor::addIdentity() {
  auto *form = tab(tabs_, "General");
  auto *setting = nm_connection_get_setting_connection(connection_.get());
  auto *name = textField(fromNm(nm_setting_connection_get_id(setting)));
  auto *interface =
      textField(fromNm(nm_setting_connection_get_interface_name(setting)),
                "Any compatible interface");
  auto *autoConnect = new QCheckBox("Connect automatically when available");
  autoConnect->setChecked(nm_setting_connection_get_autoconnect(setting));
  auto *priority = new QSpinBox;
  priority->setRange(-999, 999);
  priority->setValue(nm_setting_connection_get_autoconnect_priority(setting));
  form->addRow("Profile name", name);
  form->addRow("Interface", interface);
  form->addRow(autoConnect);
  form->addRow("Autoconnect priority", priority);
  name->selectAll();
  if (auto *wifi = nm_connection_get_setting_wireless(connection_.get());
      wifi && !nm_setting_wireless_get_ssid(wifi))
    name->setObjectName("wirelessDefaultName");

  apply_.append([=](NMConnection *draft) -> QString {
    if (name->text().trimmed().isEmpty())
      return "Enter a profile name.";
    auto *target = nm_connection_get_setting_connection(draft);
    stringProperty(G_OBJECT(target), NM_SETTING_CONNECTION_ID,
                   name->text().trimmed());
    stringProperty(G_OBJECT(target), NM_SETTING_CONNECTION_INTERFACE_NAME,
                   interface->text().trimmed());
    g_object_set(target, NM_SETTING_CONNECTION_AUTOCONNECT,
                 gboolean(autoConnect->isChecked()),
                 NM_SETTING_CONNECTION_AUTOCONNECT_PRIORITY, priority->value(),
                 nullptr);
    return {};
  });
}

void ProfileEditor::addWifi() {
  auto *form = tab(tabs_, "Wi-Fi");
  auto *wifi = nm_connection_get_setting_wireless(connection_.get());
  auto *wifiSecurity =
      nm_connection_get_setting_wireless_security(connection_.get());
  auto *auth = nm_connection_get_setting_802_1x(connection_.get());
  const auto originalSsid = ssidName(nm_setting_wireless_get_ssid(wifi));
  const auto originalSecurity = profileSecurity(wifiSecurity);
  auto *ssid = textField(originalSsid);
  if (auto *name = findChild<QLineEdit *>("wirelessDefaultName")) {
    connect(ssid, &QLineEdit::textEdited, name, [name](const QString &value) {
      if (!name->isModified())
        name->setText(value.trimmed().isEmpty() ? "Wi-Fi connection"
                                                : value.trimmed());
    });
  }
  auto *mode = new QComboBox;
  mode->addItem("Infrastructure", "infrastructure");
  mode->addItem("Access point (hotspot)", "ap");
  mode->addItem("Ad-hoc", "adhoc");
  mode->addItem("Mesh", "mesh");
  const QString originalMode = fromNm(nm_setting_wireless_get_mode(wifi));
  mode->setCurrentIndex(qMax(0, mode->findData(originalMode)));
  auto *hidden = new QCheckBox("This network does not broadcast its SSID");
  hidden->setChecked(nm_setting_wireless_get_hidden(wifi));
  auto *security = new QComboBox;
  for (const auto value :
       {Security::Open, Security::Personal, Security::Sae, Security::Enterprise,
        Security::SuiteB, Security::Owe, Security::Legacy})
    security->addItem(securityName(value), int(value));
  security->setCurrentIndex(security->findData(int(originalSecurity)));
  const bool joining = remember_ != nullptr;
  auto *password =
      secretField(joining ? QString() : "Leave blank to keep the saved value");
  auto *show = new QCheckBox("Show password");
  connect(show, &QCheckBox::toggled, password, [password](bool checked) {
    password->setEchoMode(checked ? QLineEdit::Normal : QLineEdit::Password);
  });
  form->addRow("SSID", ssid);
  form->addRow("Mode", mode);
  form->addRow(hidden);
  form->addRow("Security", security);
  form->addRow("Password / key", password);
  form->addRow(show);

  auto *eap = new QComboBox;
  eap->addItem("PEAP", "peap");
  eap->addItem("TTLS", "ttls");
  eap->addItem("TLS", "tls");
  const QString originalEap =
      auth && nm_setting_802_1x_get_num_eap_methods(auth)
          ? fromNm(nm_setting_802_1x_get_eap_method(auth, 0))
          : QString();
  if (!originalEap.isEmpty() && eap->findData(originalEap) < 0)
    eap->addItem(originalEap, originalEap);
  eap->setCurrentIndex(originalEap.isEmpty() &&
                               originalSecurity == Security::SuiteB
                           ? eap->findData("tls")
                           : qMax(0, eap->findData(originalEap)));
  auto *phase2 = new QComboBox;
  for (const auto &method : {"mschapv2", "pap", "chap", "mschap", "gtc", "md5"})
    phase2->addItem(QString::fromLatin1(method).toUpper(), method);
  const QString originalPhase2 =
      auth ? fromNm(nm_setting_802_1x_get_phase2_auth(auth)) : QString();
  phase2->setCurrentIndex(qMax(0, phase2->findData(originalPhase2)));
  auto *identity = textField(auth ? fromNm(nm_setting_802_1x_get_identity(auth))
                                  : QString());
  auto *anonymous =
      textField(auth ? fromNm(nm_setting_802_1x_get_anonymous_identity(auth))
                     : QString());
  auto *domain =
      textField(auth ? fromNm(nm_setting_802_1x_get_domain_suffix_match(auth))
                     : QString(),
                "example.org");
  form->addRow("EAP method", eap);
  form->addRow("Inner authentication", phase2);
  form->addRow("Identity", identity);
  form->addRow("Anonymous identity", anonymous);
  form->addRow("Server domain suffix", domain);
  const QString oldCa = auth && nm_setting_802_1x_get_ca_cert_scheme(auth) ==
                                    NM_SETTING_802_1X_CK_SCHEME_PATH
                            ? fromNm(nm_setting_802_1x_get_ca_cert_path(auth))
                            : QString();
  const QString oldCert =
      auth && nm_setting_802_1x_get_client_cert_scheme(auth) ==
                  NM_SETTING_802_1X_CK_SCHEME_PATH
          ? fromNm(nm_setting_802_1x_get_client_cert_path(auth))
          : QString();
  const QString oldKey =
      auth && nm_setting_802_1x_get_private_key_scheme(auth) ==
                  NM_SETTING_802_1X_CK_SCHEME_PATH
          ? fromNm(nm_setting_802_1x_get_private_key_path(auth))
          : QString();
  auto *ca = fileField(form, "CA certificate", oldCa);
  auto *cert = fileField(form, "Client certificate", oldCert);
  auto *key = fileField(form, "Private key", oldKey);
  auto *systemCa = new QCheckBox("Use system certificate authorities");
  systemCa->setChecked(auth ? nm_setting_802_1x_get_system_ca_certs(auth)
                            : false);
  form->addRow(systemCa);
  const auto updateVisibility = [=] {
    const auto type = Security(security->currentData().toInt());
    const bool eapEnabled = enterprise(type);
    const bool tls = eap->currentData().toString() == "tls";
    for (auto *widget : QList<QWidget *>{eap, identity, anonymous, domain,
                                         ca->parentWidget(), systemCa})
      form->setRowVisible(widget, eapEnabled);
    form->setRowVisible(phase2, eapEnabled && !tls);
    form->setRowVisible(cert->parentWidget(), eapEnabled && tls);
    form->setRowVisible(key->parentWidget(), eapEnabled && tls);
    const bool secret = type != Security::Open && type != Security::Owe;
    form->setRowVisible(password, secret);
    form->setRowVisible(show, secret);
    if (auto *label = qobject_cast<QLabel *>(form->labelForField(password)))
      label->setText(eapEnabled && tls ? "Private key password"
                                       : "Password / key");
  };
  connect(security, &QComboBox::currentIndexChanged, this, [=] {
    if (Security(security->currentData().toInt()) == Security::SuiteB)
      eap->setCurrentIndex(eap->findData("tls"));
    updateVisibility();
  });
  connect(eap, &QComboBox::currentIndexChanged, this, updateVisibility);
  updateVisibility();
  if (joining || originalSsid.isEmpty())
    tabs_->setCurrentIndex(1);

  apply_.append([=](NMConnection *draft) -> QString {
    auto *target = nm_connection_get_setting_wireless(draft);
    const auto bytes = ssid->text().toUtf8();
    if (ssid->text() != originalSsid || !nm_setting_wireless_get_ssid(target)) {
      if (bytes.isEmpty() || bytes.size() > 32)
        return "Enter a Wi-Fi SSID of 1 to 32 bytes.";
      g_autoptr(GBytes) value = g_bytes_new(bytes.constData(), bytes.size());
      g_object_set(target, NM_SETTING_WIRELESS_SSID, value, nullptr);
    }
    stringProperty(G_OBJECT(target), NM_SETTING_WIRELESS_MODE,
                   mode->currentData().toString());
    g_object_set(target, NM_SETTING_WIRELESS_HIDDEN,
                 gboolean(hidden->isChecked()), nullptr);
    const auto newSecurity = Security(security->currentData().toInt());
    auto *targetSecurity = nm_connection_get_setting_wireless_security(draft);
    if (newSecurity != originalSecurity ||
        (!targetSecurity && newSecurity != Security::Open)) {
      setWifiSecurity(draft, newSecurity, {});
      targetSecurity = nm_connection_get_setting_wireless_security(draft);
    }
    const QString secret = password->text();
    if (newSecurity == Security::Personal || newSecurity == Security::Sae ||
        newSecurity == Security::Legacy) {
      if (!secret.isEmpty()) {
        if (!validWifiPassword(newSecurity, secret))
          return "Enter a valid Wi-Fi password. WPA/WPA2 requires 8–63 bytes "
                 "or a 64-digit hexadecimal key.";
        const char *property = newSecurity == Security::Legacy
                                   ? NM_SETTING_WIRELESS_SECURITY_WEP_KEY0
                                   : NM_SETTING_WIRELESS_SECURITY_PSK;
        stringProperty(G_OBJECT(targetSecurity), property, secret);
        nm_setting_set_secret_flags(NM_SETTING(targetSecurity), property,
                                    NM_SETTING_SECRET_FLAG_NONE, nullptr);
      } else if (joining || newSecurity != originalSecurity) {
        return "Enter a password for this Wi-Fi network.";
      }
    }

    if (!enterprise(newSecurity)) {
      if (enterprise(originalSecurity) && originalSecurity != newSecurity)
        nm_connection_remove_setting(draft, NM_TYPE_SETTING_802_1X);
      return {};
    }

    auto *targetAuth = nm_connection_get_setting_802_1x(draft);
    const bool newAuth = !targetAuth;
    if (newAuth) {
      targetAuth = NM_SETTING_802_1X(nm_setting_802_1x_new());
      nm_connection_add_setting(draft, NM_SETTING(targetAuth));
    }
    const auto method = eap->currentData().toString();
    const bool tls = method == "tls";
    if (newAuth || method != originalEap) {
      nm_setting_802_1x_clear_eap_methods(targetAuth);
      nm_setting_802_1x_add_eap_method(targetAuth,
                                       method.toLatin1().constData());
      if (tls)
        stringProperty(G_OBJECT(targetAuth), NM_SETTING_802_1X_PHASE2_AUTH, {});
    }
    if (!tls &&
        (newAuth || method != originalEap ||
         phase2->currentIndex() != qMax(0, phase2->findData(originalPhase2))))
      stringProperty(G_OBJECT(targetAuth), NM_SETTING_802_1X_PHASE2_AUTH,
                     phase2->currentData().toString());
    stringProperty(G_OBJECT(targetAuth), NM_SETTING_802_1X_IDENTITY,
                   identity->text().trimmed());
    stringProperty(G_OBJECT(targetAuth), NM_SETTING_802_1X_ANONYMOUS_IDENTITY,
                   anonymous->text().trimmed());
    stringProperty(G_OBJECT(targetAuth), NM_SETTING_802_1X_DOMAIN_SUFFIX_MATCH,
                   domain->text().trimmed());
    g_object_set(targetAuth, NM_SETTING_802_1X_SYSTEM_CA_CERTS,
                 gboolean(systemCa->isChecked()), nullptr);
    if (newAuth && (domain->text().trimmed().isEmpty() ||
                    (ca->text().isEmpty() && !systemCa->isChecked())))
      return "For enterprise Wi-Fi, specify the server domain and a CA "
             "certificate or select system certificate authorities.";

    g_autoptr(GError) error = nullptr;
    const auto file = [](QLineEdit *field) {
      return QFile::encodeName(field->text().trimmed());
    };
    if (ca->text() != oldCa &&
        !nm_setting_802_1x_set_ca_cert(
            targetAuth, ca->text().isEmpty() ? nullptr : file(ca).constData(),
            NM_SETTING_802_1X_CK_SCHEME_PATH, nullptr, &error))
      return fromNm(error->message);
    if (tls && cert->text() != oldCert &&
        !nm_setting_802_1x_set_client_cert(
            targetAuth,
            cert->text().isEmpty() ? nullptr : file(cert).constData(),
            NM_SETTING_802_1X_CK_SCHEME_PATH, nullptr, &error))
      return fromNm(error->message);
    if (tls && key->text() != oldKey &&
        !nm_setting_802_1x_set_private_key(
            targetAuth, key->text().isEmpty() ? nullptr : file(key).constData(),
            secret.isEmpty() ? nullptr : secret.toUtf8().constData(),
            NM_SETTING_802_1X_CK_SCHEME_PATH, nullptr, &error))
      return fromNm(error->message);
    if (!secret.isEmpty()) {
      const char *property = tls ? NM_SETTING_802_1X_PRIVATE_KEY_PASSWORD
                                 : NM_SETTING_802_1X_PASSWORD;
      stringProperty(G_OBJECT(targetAuth), property, secret);
      nm_setting_set_secret_flags(NM_SETTING(targetAuth), property,
                                  NM_SETTING_SECRET_FLAG_NONE, nullptr);
    }
    return {};
  });
}

void ProfileEditor::addLink() {
  auto *form = tab(tabs_, "Link");
  const bool wifi = nm_connection_get_setting_wireless(connection_.get());
  auto setting = [wifi](NMConnection *draft) {
    return wifi ? G_OBJECT(nm_connection_get_setting_wireless(draft))
                : G_OBJECT(nm_connection_get_setting_wired(draft));
  };
  guint currentMtu = 0;
  g_object_get(setting(connection_.get()), "mtu", &currentMtu, nullptr);
  auto *mtu = new QSpinBox;
  mtu->setRange(0, 65535);
  mtu->setSpecialValueText("Automatic");
  mtu->setValue(std::min(currentMtu, 65535u));
  auto *mac = textField(
      nullableProperty(setting(connection_.get()), "cloned-mac-address"),
      "Default");
  mac->setToolTip(
      "Enter a MAC address, permanent, preserve, random, or stable.");
  form->addRow("MTU", mtu);
  form->addRow("Assigned MAC address", mac);
  apply_.append([=](NMConnection *draft) -> QString {
    auto *target = setting(draft);
    if (currentMtu <= 65535 || mtu->value() != 65535)
      g_object_set(target, "mtu", guint(mtu->value()), nullptr);
    stringProperty(target, "cloned-mac-address", mac->text().trimmed());
    return {};
  });
}

void ProfileEditor::addMobile() {
  auto *form = tab(tabs_, "Mobile");
  auto *gsm = nm_connection_get_setting_gsm(connection_.get());
  auto *automatic =
      new QCheckBox("Determine APN and credentials from the provider");
  automatic->setChecked(nm_setting_gsm_get_auto_config(gsm));
  auto *apn = textField(nm_setting_gsm_get_apn(gsm));
  auto *name = textField(nm_setting_gsm_get_username(gsm));
  auto *password = secretField("Leave blank to keep the saved value");
  auto *pin = secretField("Leave blank to keep the saved value");
  form->addRow(automatic);
  form->addRow("APN", apn);
  form->addRow("Username", name);
  form->addRow("Password", password);
  form->addRow("SIM PIN", pin);
  apply_.append([=](NMConnection *draft) -> QString {
    auto *target = G_OBJECT(nm_connection_get_setting_gsm(draft));
    g_object_set(target, NM_SETTING_GSM_AUTO_CONFIG,
                 gboolean(automatic->isChecked()), nullptr);
    stringProperty(target, NM_SETTING_GSM_APN, apn->text().trimmed());
    stringProperty(target, NM_SETTING_GSM_USERNAME, name->text());
    if (!password->text().isEmpty()) {
      stringProperty(target, NM_SETTING_GSM_PASSWORD, password->text());
      nm_setting_set_secret_flags(NM_SETTING(target), NM_SETTING_GSM_PASSWORD,
                                  NM_SETTING_SECRET_FLAG_NONE, nullptr);
    }
    if (!pin->text().isEmpty()) {
      stringProperty(target, NM_SETTING_GSM_PIN, pin->text());
      nm_setting_set_secret_flags(NM_SETTING(target), NM_SETTING_GSM_PIN,
                                  NM_SETTING_SECRET_FLAG_NONE, nullptr);
    }
    return {};
  });
}

void ProfileEditor::addVpn() {
  auto *form = tab(tabs_, "VPN");
  auto *vpn = nm_connection_get_setting_vpn(connection_.get());
  auto *service = new QLabel(fromNm(nm_setting_vpn_get_service_type(vpn)));
  labelRole(service, "muted");
  auto *user = textField(nm_setting_vpn_get_user_name(vpn));
  auto *entries = new QPlainTextEdit;
  entries->setPlaceholderText("One plugin setting per line, as key=value");
  QStringList keys;
  nm_setting_vpn_foreach_data_item(
      vpn,
      +[](const char *key, const char *value, gpointer data) {
        static_cast<QStringList *>(data)->append(fromNm(key) + "=" +
                                                 fromNm(value));
      },
      &keys);
  keys.sort();
  const QString originalData = keys.join('\n');
  entries->setPlainText(originalData);
  auto *password = secretField("Leave blank to keep the saved value");
  form->addRow("Plugin", service);
  form->addRow("Username", user);
  form->addRow("Plugin settings", entries);
  form->addRow("VPN password", password);
  apply_.append([=](NMConnection *draft) -> QString {
    auto *target = nm_connection_get_setting_vpn(draft);
    stringProperty(G_OBJECT(target), NM_SETTING_VPN_USER_NAME,
                   user->text().trimmed());
    if (entries->toPlainText() != originalData) {
      QStringList oldKeys;
      nm_setting_vpn_foreach_data_item(
          target,
          +[](const char *key, const char *, gpointer data) {
            static_cast<QStringList *>(data)->append(fromNm(key));
          },
          &oldKeys);
      for (const auto &key : oldKeys)
        nm_setting_vpn_remove_data_item(target, key.toUtf8().constData());
      for (const auto &line : splitLines(entries->toPlainText())) {
        const auto separator = line.indexOf('=');
        if (separator <= 0 || line.left(separator).trimmed().isEmpty())
          return "Use key=value for each VPN plugin setting.";
        nm_setting_vpn_add_data_item(
            target, line.left(separator).trimmed().toUtf8().constData(),
            line.mid(separator + 1).toUtf8().constData());
      }
    }
    if (!password->text().isEmpty()) {
      nm_setting_vpn_add_secret(target, "password",
                                password->text().toUtf8().constData());
      nm_setting_set_secret_flags(NM_SETTING(target), "password",
                                  NM_SETTING_SECRET_FLAG_NONE, nullptr);
    }
    return {};
  });
}

void ProfileEditor::addWireGuard() {
  auto *form = tab(tabs_, "WireGuard");
  auto *wireGuard = NM_SETTING_WIREGUARD(
      nm_connection_get_setting(connection_.get(), NM_TYPE_SETTING_WIREGUARD));
  auto *port = new QSpinBox;
  port->setRange(0, 65535);
  port->setSpecialValueText("Automatic");
  port->setValue(nm_setting_wireguard_get_listen_port(wireGuard));
  auto *mtu = new QSpinBox;
  mtu->setRange(0, 65535);
  mtu->setSpecialValueText("Automatic");
  mtu->setValue(std::min(nm_setting_wireguard_get_mtu(wireGuard), 65535u));
  auto *privateKey = secretField("Leave blank to keep the saved key");
  auto *peerRoutes = new QCheckBox("Install routes for peer Allowed IPs");
  peerRoutes->setChecked(nm_setting_wireguard_get_peer_routes(wireGuard));
  auto *peers = new QPlainTextEdit;
  peers->setPlaceholderText("Public key | Endpoint | Allowed IPs | Keepalive");
  peers->setToolTip(
      "One peer per line. Separate fields with | and Allowed IPs with commas.");
  QStringList original;
  for (guint index = 0; index < nm_setting_wireguard_get_peers_len(wireGuard);
       ++index) {
    auto *peer = nm_setting_wireguard_get_peer(wireGuard, index);
    QStringList ips;
    for (guint ip = 0; ip < nm_wireguard_peer_get_allowed_ips_len(peer); ++ip)
      ips.append(fromNm(nm_wireguard_peer_get_allowed_ip(peer, ip, nullptr)));
    original.append(QStringLiteral("%1 | %2 | %3 | %4")
                        .arg(fromNm(nm_wireguard_peer_get_public_key(peer)),
                             fromNm(nm_wireguard_peer_get_endpoint(peer)),
                             ips.join(", "))
                        .arg(nm_wireguard_peer_get_persistent_keepalive(peer)));
  }
  peers->setPlainText(original.join('\n'));
  form->addRow("Private key", privateKey);
  form->addRow("Listen port", port);
  form->addRow("MTU", mtu);
  form->addRow(peerRoutes);
  form->addRow("Peers", peers);
  form->addRow(
      label("Peers use public key | endpoint | allowed IPs | keepalive.",
            "muted", true));
  apply_.append([=](NMConnection *draft) -> QString {
    auto *target = NM_SETTING_WIREGUARD(
        nm_connection_get_setting(draft, NM_TYPE_SETTING_WIREGUARD));
    g_object_set(target, NM_SETTING_WIREGUARD_LISTEN_PORT, guint(port->value()),
                 NM_SETTING_WIREGUARD_MTU, guint(mtu->value()),
                 NM_SETTING_WIREGUARD_PEER_ROUTES,
                 gboolean(peerRoutes->isChecked()), nullptr);
    if (!privateKey->text().trimmed().isEmpty()) {
      const auto value = privateKey->text().trimmed().toLatin1();
      if (QByteArray::fromBase64Encoding(
              value, QByteArray::AbortOnBase64DecodingErrors)
              .decoded.size() != 32)
        return "Enter a WireGuard private key encoded as 32 bytes of Base64.";
      stringProperty(G_OBJECT(target), NM_SETTING_WIREGUARD_PRIVATE_KEY,
                     QString::fromLatin1(value));
      nm_setting_set_secret_flags(NM_SETTING(target),
                                  NM_SETTING_WIREGUARD_PRIVATE_KEY,
                                  NM_SETTING_SECRET_FLAG_NONE, nullptr);
    }

    const QStringList lines = splitLines(peers->toPlainText());
    if (lines == original)
      return {};
    using PeerPtr =
        std::unique_ptr<NMWireGuardPeer, decltype(&nm_wireguard_peer_unref)>;
    std::vector<PeerPtr> updated;
    QSet<QByteArray> keys;
    for (const auto &line : lines) {
      const auto columns = line.split('|');
      if (columns.size() != 4)
        return "Use four fields separated by | for each WireGuard peer.";
      const auto publicKey = columns[0].trimmed().toLatin1();
      const auto endpoint = columns[1].trimmed().toLatin1();
      const auto ips = splitFields(columns[2]);
      bool validKeepalive = false;
      const auto keepalive = columns[3].trimmed().isEmpty()
                                 ? 0
                                 : columns[3].trimmed().toUInt(&validKeepalive);
      if ((!columns[3].trimmed().isEmpty() && !validKeepalive) ||
          keepalive > 65535)
        return "WireGuard keepalive must be between 0 and 65535 seconds.";
      if (keys.contains(publicKey))
        return "Enter each WireGuard peer public key only once.";
      keys.insert(publicKey);
      auto *existing = nm_setting_wireguard_get_peer_by_public_key(
          target, publicKey.constData(), nullptr);
      PeerPtr peer(existing ? nm_wireguard_peer_new_clone(existing, TRUE)
                            : nm_wireguard_peer_new(),
                   nm_wireguard_peer_unref);
      if (!nm_wireguard_peer_set_public_key(peer.get(), publicKey.constData(),
                                            FALSE))
        return "A WireGuard peer public key is invalid.";
      if (!nm_wireguard_peer_set_endpoint(
              peer.get(), endpoint.isEmpty() ? nullptr : endpoint.constData(),
              FALSE))
        return "WireGuard peer endpoints use host:port or [IPv6]:port.";
      nm_wireguard_peer_set_persistent_keepalive(peer.get(),
                                                 guint16(keepalive));
      nm_wireguard_peer_clear_allowed_ips(peer.get());
      for (const auto &ip : ips) {
        if (!nm_wireguard_peer_append_allowed_ip(
                peer.get(), ip.toLatin1().constData(), FALSE))
          return "A WireGuard Allowed IP is invalid. Use address/prefix "
                 "notation.";
      }
      updated.push_back(std::move(peer));
    }
    nm_setting_wireguard_clear_peers(target);
    for (const auto &peer : updated)
      nm_setting_wireguard_append_peer(target, peer.get());
    return {};
  });
}

void ProfileEditor::addIp(int family) {
  const bool ipv4 = family == AF_INET;
  const QString title = ipv4 ? "IPv4" : "IPv6";
  auto *form = tab(tabs_, title);
  auto setting = [ipv4](NMConnection *draft) {
    return ipv4 ? nm_connection_get_setting_ip4_config(draft)
                : nm_connection_get_setting_ip6_config(draft);
  };
  auto *ip = setting(connection_.get());
  auto *method = new QComboBox;
  method->addItem("Automatic", "auto");
  method->addItem("Manual", "manual");
  method->addItem("Link-local only", "link-local");
  method->addItem("Shared to other computers", "shared");
  method->addItem("Disabled", "disabled");
  if (!ipv4) {
    method->addItem("DHCP only", "dhcp");
    method->addItem("Ignore", "ignore");
  }
  const QString originalMethod =
      ip ? fromNm(nm_setting_ip_config_get_method(ip)) : QString("auto");
  if (!originalMethod.isEmpty() && method->findData(originalMethod) < 0)
    method->addItem(originalMethod, originalMethod);
  method->setCurrentIndex(qMax(0, method->findData(originalMethod)));
  QStringList addressList, dnsList, searchList, routeList;
  for (guint i = 0; ip && i < nm_setting_ip_config_get_num_addresses(ip); ++i) {
    auto *address = nm_setting_ip_config_get_address(ip, i);
    addressList.append(QStringLiteral("%1/%2")
                           .arg(fromNm(nm_ip_address_get_address(address)))
                           .arg(nm_ip_address_get_prefix(address)));
  }
  for (guint i = 0; ip && i < nm_setting_ip_config_get_num_dns(ip); ++i)
    dnsList.append(fromNm(nm_setting_ip_config_get_dns(ip, i)));
  for (guint i = 0; ip && i < nm_setting_ip_config_get_num_dns_searches(ip);
       ++i)
    searchList.append(fromNm(nm_setting_ip_config_get_dns_search(ip, i)));
  for (guint i = 0; ip && i < nm_setting_ip_config_get_num_routes(ip); ++i) {
    auto *route = nm_setting_ip_config_get_route(ip, i);
    const auto hop = fromNm(nm_ip_route_get_next_hop(route));
    routeList.append(QStringLiteral("%1/%2 %3 %4")
                         .arg(fromNm(nm_ip_route_get_dest(route)))
                         .arg(nm_ip_route_get_prefix(route))
                         .arg(hop.isEmpty() ? "-" : hop)
                         .arg(nm_ip_route_get_metric(route)));
  }
  auto *address = textField(addressList.join(", "),
                            ipv4 ? "192.168.1.20/24" : "2001:db8::20/64");
  auto *gateway =
      textField(ip ? fromNm(nm_setting_ip_config_get_gateway(ip)) : QString());
  auto *dns = textField(dnsList.join(", "), "Separate servers with commas");
  auto *search = textField(searchList.join(", "));
  auto *routes = new QPlainTextEdit(routeList.join('\n'));
  routes->setPlaceholderText(ipv4 ? "10.20.0.0/16 192.168.1.1 100"
                                  : "2001:db8:1::/64 fe80::1 100");
  routes->setMaximumHeight(78);
  routes->setToolTip("One route per line: destination/prefix next-hop metric. "
                     "Use - for no next hop and -1 for the default metric.");
  auto *ignoreDns = new QCheckBox("Ignore DNS received automatically");
  ignoreDns->setChecked(ip && nm_setting_ip_config_get_ignore_auto_dns(ip));
  auto *noDefault =
      new QCheckBox("Do not use this connection as the default route");
  noDefault->setChecked(ip && nm_setting_ip_config_get_never_default(ip));
  form->addRow("Method", method);
  form->addRow("Addresses", address);
  form->addRow("Gateway", gateway);
  form->addRow("DNS servers", dns);
  form->addRow("Search domains", search);
  form->addRow("Static routes", routes);
  form->addRow(ignoreDns);
  form->addRow(noDefault);

  apply_.append([=](NMConnection *draft) -> QString {
    auto *target = setting(draft);
    const QString selected = method->currentData().toString();
    const bool inactive = selected == "disabled" || selected == "ignore";
    if (!target) {
      if (selected == "auto" && address->text().isEmpty() &&
          gateway->text().isEmpty() && dns->text().isEmpty() &&
          search->text().isEmpty() && routes->toPlainText().isEmpty() &&
          !ignoreDns->isChecked() && !noDefault->isChecked())
        return {};
      target = NM_SETTING_IP_CONFIG(ipv4 ? nm_setting_ip4_config_new()
                                         : nm_setting_ip6_config_new());
      nm_connection_add_setting(draft, NM_SETTING(target));
    }
    stringProperty(G_OBJECT(target), NM_SETTING_IP_CONFIG_METHOD, selected);
    g_object_set(target, NM_SETTING_IP_CONFIG_IGNORE_AUTO_DNS,
                 gboolean(!inactive && ignoreDns->isChecked()),
                 NM_SETTING_IP_CONFIG_NEVER_DEFAULT,
                 gboolean(noDefault->isChecked()), nullptr);
    const auto newAddresses =
        inactive ? QStringList{} : splitFields(address->text());
    const auto newDns = inactive ? QStringList{} : splitFields(dns->text());
    const auto newSearch =
        inactive ? QStringList{} : splitFields(search->text());
    const auto newRoutes =
        inactive ? QStringList{} : splitLines(routes->toPlainText());
    stringProperty(G_OBJECT(target), NM_SETTING_IP_CONFIG_GATEWAY,
                   inactive ? QString() : gateway->text().trimmed());

    if (newAddresses != addressList) {
      nm_setting_ip_config_clear_addresses(target);
      for (const auto &item : newAddresses) {
        QHostAddress parsed;
        int prefix;
        if (!addressParts(item, family, parsed, prefix))
          return title +
                 " address requires a matching IP address and prefix length.";
        g_autoptr(GError) error = nullptr;
        auto *value = nm_ip_address_new(
            family, parsed.toString().toLatin1().constData(), prefix, &error);
        if (!value)
          return fromNm(error->message);
        nm_setting_ip_config_add_address(target, value);
        nm_ip_address_unref(value);
      }
    }
    if (newDns != dnsList) {
      nm_setting_ip_config_clear_dns(target);
      for (const auto &server : newDns) {
        if (!nm_setting_ip_config_add_dns(target, server.toUtf8().constData()))
          return title + " contains an invalid or duplicate DNS server.";
      }
    }
    if (newSearch != searchList) {
      nm_setting_ip_config_clear_dns_searches(target);
      for (const auto &domain : newSearch)
        nm_setting_ip_config_add_dns_search(target,
                                            domain.toUtf8().constData());
    }
    if (newRoutes != routeList) {
      nm_setting_ip_config_clear_routes(target);
      for (const auto &line : newRoutes) {
        const auto fields = splitFields(line);
        QHostAddress parsed;
        int prefix;
        bool validMetric = true;
        const auto metric =
            fields.size() == 3 ? fields[2].toLongLong(&validMetric) : -1;
        if (fields.isEmpty() || fields.size() > 3 || !validMetric ||
            !addressParts(fields[0], family, parsed, prefix))
          return title + " route format is destination/prefix, optional next "
                         "hop, and optional metric.";
        const QByteArray hop = fields.size() >= 2 && fields[1] != "-"
                                   ? fields[1].toLatin1()
                                   : QByteArray();
        g_autoptr(GError) error = nullptr;
        auto *route = nm_ip_route_new(
            family, parsed.toString().toLatin1().constData(), prefix,
            hop.isEmpty() ? nullptr : hop.constData(), metric, &error);
        if (!route)
          return fromNm(error->message);
        nm_setting_ip_config_add_route(target, route);
        nm_ip_route_unref(route);
      }
    }
    return {};
  });
}

void ProfileEditor::commit() {
  ConnectionPtr draft(nm_simple_connection_new_clone(connection_.get()));
  for (const auto &apply : apply_) {
    const auto error = apply(draft.get());
    if (!error.isEmpty()) {
      error_->setText(error);
      error_->show();
      return;
    }
  }
  g_autoptr(GError) error = nullptr;
  if (!nm_connection_normalize(draft.get(), nullptr, nullptr, &error)) {
    error_->setText(fromNm(error->message));
    error_->show();
    return;
  }
  connection_ = std::move(draft);
  accept();
}

bool requestWifiPassword(QWidget *parent, const Entry &entry, QString &password,
                         bool &remember) {
  QDialog dialog(parent);
  dialog.setWindowTitle("Join Wi-Fi network");
  dialog.setMinimumWidth(410);
  auto *layout = new QVBoxLayout(&dialog);
  layout->setContentsMargins(22, 20, 22, 20);
  layout->setSpacing(12);
  auto *heading = new QLabel("Join " + entry.name);
  labelRole(heading, "dialogHeading");
  layout->addWidget(heading);
  auto *label = new QLabel(securityName(entry.security));
  labelRole(label, "muted");
  layout->addWidget(label);
  auto *field = secretField("Network password");
  field->setAccessibleName("Network password");
  layout->addWidget(field);
  auto *show = new QCheckBox("Show password");
  auto *save = new QCheckBox("Save this connection");
  save->setChecked(true);
  layout->addWidget(show);
  layout->addWidget(save);
  auto *error = new QLabel;
  labelRole(error, "error");
  error->hide();
  layout->addWidget(error);
  auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
  buttons->button(QDialogButtonBox::Cancel)->setIcon(QIcon());
  auto *join = buttons->addButton("Connect", QDialogButtonBox::AcceptRole);
  join->setProperty("role", "primary");
  join->setDefault(true);
  layout->addWidget(buttons);
  QObject::connect(show, &QCheckBox::toggled, field, [field](bool checked) {
    field->setEchoMode(checked ? QLineEdit::Normal : QLineEdit::Password);
  });
  QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
    if (field->text().isEmpty() ||
        !validWifiPassword(entry.security, field->text())) {
      error->setText("Enter a valid network password.");
      error->show();
      return;
    }
    dialog.accept();
  });
  QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog,
                   &QDialog::reject);
  field->setFocus();
  if (dialog.exec() != QDialog::Accepted)
    return false;
  password = field->text();
  remember = save->isChecked();
  return true;
}
