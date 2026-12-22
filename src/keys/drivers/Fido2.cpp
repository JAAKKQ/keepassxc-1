/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 or (at your option)
 *  version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "Fido2.h"

#include "config-keepassx.h"
#include "crypto/Random.h"

#include <QMutexLocker>

#ifdef KPXC_FEATURE_FIDO2
#include <botan/mem_ops.h>
#include <fido.h>

#include <memory>
#include <vector>

namespace
{
    constexpr size_t MaxDevices = 16;
    constexpr int HmacSecretSize = 32;
    constexpr int ClientDataSize = 32;
    constexpr int UserIdSize = 32;

    struct DeviceDeleter
    {
        void operator()(fido_dev_t* device) const
        {
            fido_dev_close(device);
            fido_dev_free(&device);
        }
    };
    struct CredentialDeleter
    {
        void operator()(fido_cred_t* credential) const
        {
            fido_cred_free(&credential);
        }
    };
    struct AssertionDeleter
    {
        void operator()(fido_assert_t* assertion) const
        {
            fido_assert_free(&assertion);
        }
    };
    using DevicePtr = std::unique_ptr<fido_dev_t, DeviceDeleter>;
    using CredentialPtr = std::unique_ptr<fido_cred_t, CredentialDeleter>;
    using AssertionPtr = std::unique_ptr<fido_assert_t, AssertionDeleter>;

    // UTF-8 copy of a PIN that is wiped when it is no longer needed
    class PinBuffer
    {
    public:
        explicit PinBuffer(const QString& pin)
            : m_data(pin.toUtf8())
        {
        }
        ~PinBuffer()
        {
            Botan::secure_scrub_memory(m_data.data(), m_data.size());
        }
        const char* get() const
        {
            return m_data.isEmpty() ? nullptr : m_data.constData();
        }

    private:
        QByteArray m_data;
        Q_DISABLE_COPY(PinBuffer)
    };

    const unsigned char* bytes(const QByteArray& data)
    {
        return reinterpret_cast<const unsigned char*>(data.constData());
    }

    Fido2::Result toResult(int code, QString* error)
    {
        switch (code) {
        case FIDO_OK:
            return Fido2::Result::Success;
        case FIDO_ERR_NO_CREDENTIALS:
            return Fido2::Result::NoCredential;
        case FIDO_ERR_PIN_REQUIRED:
        case FIDO_ERR_PIN_NOT_SET:
            return Fido2::Result::PinRequired;
        case FIDO_ERR_PIN_INVALID:
            return Fido2::Result::PinInvalid;
        case FIDO_ERR_ACTION_TIMEOUT:
        case FIDO_ERR_KEEPALIVE_CANCEL:
        case FIDO_ERR_OPERATION_DENIED:
        case FIDO_ERR_NOT_ALLOWED:
            return Fido2::Result::Canceled;
        default:
            if (error) {
                *error = Fido2::tr("Security key error: %1").arg(QString::fromLatin1(fido_strerr(code)));
            }
            return Fido2::Result::Error;
        }
    }

    bool isWindowsHello(const fido_dev_t* device)
    {
#ifdef Q_OS_WIN
        return fido_dev_is_winhello(device);
#else
        Q_UNUSED(device)
        return false;
#endif
    }

    std::vector<DevicePtr> openDevices()
    {
        std::vector<DevicePtr> devices;
        // libfido2 keeps its state per thread and operations run on worker threads
        fido_init(0);

        auto* list = fido_dev_info_new(MaxDevices);
        if (!list) {
            return devices;
        }

        size_t found = 0;
        if (fido_dev_info_manifest(list, MaxDevices, &found) == FIDO_OK) {
            for (size_t i = 0; i < found; ++i) {
                DevicePtr device(fido_dev_new_with_info(fido_dev_info_ptr(list, i)));
                if (!device || fido_dev_open_with_info(device.get()) != FIDO_OK) {
                    continue;
                }
                if (isWindowsHello(device.get())) {
                    // The platform dialog handles device selection and PIN entry
                    devices.clear();
                    devices.push_back(std::move(device));
                    break;
                }
                if (fido_dev_is_fido2(device.get())) {
                    devices.push_back(std::move(device));
                }
            }
        }
        fido_dev_info_free(&list, MaxDevices);
        return devices;
    }

    AssertionPtr newAssertion(const QString& relyingPartyId, const QList<QByteArray>& credentialIds)
    {
        AssertionPtr assertion(fido_assert_new());
        const auto clientData = randomGen()->randomArray(ClientDataSize);
        if (!assertion || fido_assert_set_rp(assertion.get(), relyingPartyId.toUtf8().constData()) != FIDO_OK
            || fido_assert_set_clientdata(assertion.get(), bytes(clientData), clientData.size()) != FIDO_OK) {
            return {};
        }
        for (const auto& id : credentialIds) {
            if (fido_assert_allow_cred(assertion.get(), bytes(id), id.size()) != FIDO_OK) {
                return {};
            }
        }
        return assertion;
    }

    // Silently check whether a device holds one of the credentials
    bool hasCredential(fido_dev_t* device, const QString& relyingPartyId, const QList<QByteArray>& credentialIds)
    {
        // Some devices reject long allow lists, probe credentials one by one
        for (const auto& id : credentialIds) {
            const auto assertion = newAssertion(relyingPartyId, {id});
            if (assertion && fido_assert_set_up(assertion.get(), FIDO_OPT_FALSE) == FIDO_OK
                && fido_dev_get_assert(device, assertion.get(), nullptr) == FIDO_OK) {
                return true;
            }
        }
        return false;
    }

    int requestHmacSecret(fido_dev_t* device,
                          const QString& relyingPartyId,
                          const QList<QByteArray>& credentialIds,
                          const QByteArray& salt,
                          const char* pin,
                          Fido2::Credential& credential)
    {
        const auto assertion = newAssertion(relyingPartyId, credentialIds);
        if (!assertion) {
            return FIDO_ERR_INTERNAL;
        }

        int code = fido_assert_set_extensions(assertion.get(), FIDO_EXT_HMAC_SECRET);
        if (code == FIDO_OK) {
            code = fido_assert_set_hmac_salt(assertion.get(), bytes(salt), salt.size());
        }
        if (code == FIDO_OK) {
            code = fido_assert_set_uv(assertion.get(), FIDO_OPT_TRUE);
        }
        if (code == FIDO_OK) {
            code = fido_dev_get_assert(device, assertion.get(), pin);
        }
        if (code != FIDO_OK) {
            return code;
        }

        if (fido_assert_count(assertion.get()) < 1
            || fido_assert_hmac_secret_len(assertion.get(), 0) != static_cast<size_t>(HmacSecretSize)) {
            return FIDO_ERR_UNSUPPORTED_EXTENSION;
        }
        credential.hmacSecret =
            QByteArray(reinterpret_cast<const char*>(fido_assert_hmac_secret_ptr(assertion.get(), 0)), HmacSecretSize);

        // Authenticators may omit the credential id if only one was requested
        if (fido_assert_id_len(assertion.get(), 0) > 0) {
            credential.id = QByteArray(reinterpret_cast<const char*>(fido_assert_id_ptr(assertion.get(), 0)),
                                       static_cast<int>(fido_assert_id_len(assertion.get(), 0)));
        } else if (credentialIds.size() == 1) {
            credential.id = credentialIds.first();
        } else {
            return FIDO_ERR_INVALID_CREDENTIAL;
        }
        return FIDO_OK;
    }

    class InteractionGuard
    {
    public:
        explicit InteractionGuard(Fido2* fido2)
            : m_fido2(fido2)
        {
            emit m_fido2->interactionStarted();
        }
        ~InteractionGuard()
        {
            emit m_fido2->interactionCompleted();
        }

    private:
        Fido2* m_fido2;
        Q_DISABLE_COPY(InteractionGuard)
    };
} // namespace
#endif

Fido2* Fido2::s_instance(nullptr);

Fido2::Fido2(QObject* parent)
    : QObject(parent)
{
}

Fido2* Fido2::instance()
{
    if (!s_instance) {
        s_instance = new Fido2();
    }
    return s_instance;
}

/**
 * Replace the driver, for example with a simulated security key.
 * Ownership stays with the caller, pass nullptr to restore the default driver.
 */
void Fido2::setInstance(Fido2* instance)
{
    s_instance = instance;
}

/**
 * @return true if this build can communicate with FIDO2 security keys
 */
bool Fido2::isAvailable() const
{
#ifdef KPXC_FEATURE_FIDO2
    return true;
#else
    return false;
#endif
}

/**
 * @return true if the operating system asks for the PIN of the security key
 */
bool Fido2::platformHandlesPin() const
{
#ifdef Q_OS_WIN
    return true;
#else
    return false;
#endif
}

/**
 * Create a new credential and evaluate its hmac-secret for the given salt.
 *
 * @param relyingPartyId relying party the credential is bound to
 * @param name user visible name of the credential
 * @param salt input for the hmac-secret extension
 * @param excludeIds credentials which must not exist on the same security key
 * @param pin PIN of the security key, ignored if the platform handles it
 * @param credential created credential
 * @param error detailed error message
 */
Fido2::Result Fido2::createCredential(const QString& relyingPartyId,
                                      const QString& name,
                                      const QByteArray& salt,
                                      const QList<QByteArray>& excludeIds,
                                      const QString& pin,
                                      Credential& credential,
                                      QString* error)
{
#ifdef KPXC_FEATURE_FIDO2
    QMutexLocker lock(&m_mutex);

    const auto devices = openDevices();
    if (devices.empty()) {
        return Result::NoDevice;
    }
    if (devices.size() > 1) {
        if (error) {
            *error = tr("Multiple security keys found. Please connect only the key you want to add.");
        }
        return Result::Error;
    }
    auto* device = devices.front().get();
    const bool windowsHello = isWindowsHello(device);

    CredentialPtr cred(fido_cred_new());
    if (!cred) {
        return Result::Error;
    }

    // A random user id prevents replacing credentials of other databases on the same key
    const auto clientData = randomGen()->randomArray(ClientDataSize);
    const auto userId = randomGen()->randomArray(UserIdSize);
    const auto rpId = relyingPartyId.toUtf8();
    const auto userName = name.toUtf8();

    int code = fido_cred_set_type(cred.get(), COSE_ES256);
    if (code == FIDO_OK) {
        code = fido_cred_set_clientdata(cred.get(), bytes(clientData), clientData.size());
    }
    if (code == FIDO_OK) {
        code = fido_cred_set_rp(cred.get(), rpId.constData(), "KeePassXC");
    }
    if (code == FIDO_OK) {
        code = fido_cred_set_user(
            cred.get(), bytes(userId), userId.size(), userName.constData(), userName.constData(), nullptr);
    }
    if (code == FIDO_OK) {
        code = fido_cred_set_extensions(cred.get(), FIDO_EXT_HMAC_SECRET | FIDO_EXT_CRED_PROTECT);
    }
    if (code == FIDO_OK) {
        // Never reveal or use the credential without user verification
        code = fido_cred_set_prot(cred.get(), FIDO_CRED_PROT_UV_REQUIRED);
    }
    if (code == FIDO_OK && windowsHello) {
        // webauthn.dll ignores hmac-secret unless a discoverable credential is requested
        code = fido_cred_set_rk(cred.get(), FIDO_OPT_TRUE);
    }
    if (code == FIDO_OK && windowsHello) {
        code = fido_cred_set_uv(cred.get(), FIDO_OPT_TRUE);
    }
    for (const auto& id : excludeIds) {
        if (code == FIDO_OK) {
            code = fido_cred_exclude(cred.get(), bytes(id), id.size());
        }
    }
    if (code != FIDO_OK) {
        return toResult(code, error);
    }

    const PinBuffer pinBuffer(windowsHello ? QString() : pin);
    InteractionGuard guard(this);
    code = fido_dev_make_cred(device, cred.get(), pinBuffer.get());
    if (code == FIDO_ERR_CREDENTIAL_EXCLUDED) {
        if (error) {
            *error = tr("This security key is already registered.");
        }
        return Result::Error;
    }
    if (code != FIDO_OK) {
        return toResult(code, error);
    }

    credential.id =
        QByteArray(reinterpret_cast<const char*>(fido_cred_id_ptr(cred.get())), fido_cred_id_len(cred.get()));

    // Also proves that the security key supports the extension before relying on it
    code = requestHmacSecret(device, relyingPartyId, {credential.id}, salt, pinBuffer.get(), credential);
    if (code == FIDO_ERR_UNSUPPORTED_EXTENSION) {
        if (error) {
            *error = tr("This security key does not support the hmac-secret extension.");
        }
        return Result::Error;
    }
    return toResult(code, error);
#else
    Q_UNUSED(relyingPartyId)
    Q_UNUSED(name)
    Q_UNUSED(salt)
    Q_UNUSED(excludeIds)
    Q_UNUSED(pin)
    Q_UNUSED(credential)
    if (error) {
        *error = tr("This version of KeePassXC was built without FIDO2 support.");
    }
    return Result::Error;
#endif
}

/**
 * Evaluate the hmac-secret of any connected security key that holds one of the credentials.
 *
 * @param relyingPartyId relying party the credentials are bound to
 * @param credentialIds acceptable credentials
 * @param salt input for the hmac-secret extension
 * @param pin PIN of the security key, ignored if the platform handles it
 * @param credential credential that was used and its hmac-secret output
 * @param error detailed error message
 */
Fido2::Result Fido2::getHmacSecret(const QString& relyingPartyId,
                                   const QList<QByteArray>& credentialIds,
                                   const QByteArray& salt,
                                   const QString& pin,
                                   Credential& credential,
                                   QString* error)
{
#ifdef KPXC_FEATURE_FIDO2
    QMutexLocker lock(&m_mutex);

    const auto devices = openDevices();
    if (devices.empty()) {
        return Result::NoDevice;
    }

    for (const auto& device : devices) {
        const bool windowsHello = isWindowsHello(device.get());
        // Probing is only needed to choose between devices, some require a PIN even for that
        if (devices.size() > 1 && !hasCredential(device.get(), relyingPartyId, credentialIds)) {
            continue;
        }

        const PinBuffer pinBuffer(windowsHello ? QString() : pin);
        InteractionGuard guard(this);
        return toResult(
            requestHmacSecret(device.get(), relyingPartyId, credentialIds, salt, pinBuffer.get(), credential), error);
    }
    if (devices.size() > 1) {
        // Protected credentials cannot be discovered without a PIN, which must not be tried on every device
        if (error) {
            *error = tr("Multiple security keys found. Please connect only the key you want to use.");
        }
        return Result::Error;
    }
    return Result::NoCredential;
#else
    Q_UNUSED(relyingPartyId)
    Q_UNUSED(credentialIds)
    Q_UNUSED(salt)
    Q_UNUSED(pin)
    Q_UNUSED(credential)
    if (error) {
        *error = tr("This version of KeePassXC was built without FIDO2 support.");
    }
    return Result::Error;
#endif
}

QString Fido2::resultMessage(Result result)
{
    switch (result) {
    case Result::Success:
        return {};
    case Result::NoDevice:
        return tr("No FIDO2 security key found. Please connect it to continue.");
    case Result::NoCredential:
        return tr("The connected security key is not registered with this database.");
    case Result::PinRequired:
        return tr("The security key requires a PIN. Set one if the key does not have a PIN yet.");
    case Result::PinInvalid:
        return tr("The PIN of the security key is incorrect.");
    case Result::Canceled:
        return tr("The security key operation was canceled or timed out.");
    case Result::Error:
        break;
    }
    return tr("Communication with the security key failed.");
}
