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

#include "Fido2KeyData.h"

#include "crypto/Random.h"
#include "crypto/SymmetricCipher.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

const QString Fido2KeyData::PublicCustomDataKey = QStringLiteral("authentication_factors");
const QString Fido2KeyData::RelyingPartyId = QStringLiteral("fido2.keepass.nodomain");

namespace
{
    const QString CompatVersion = QStringLiteral("1");
    const QString Fido2Es256Uuid = QStringLiteral("15f77f9d-a65c-4a2e-b2b5-171f7b2df41a");
    const QString KeyTypeAesCbc = QStringLiteral("AES-CBC");
    constexpr int KeySaltSize = 16;

    QString encode(const QByteArray& data)
    {
        return QString::fromLatin1(data.toBase64());
    }

    QByteArray decode(const QJsonValue& value)
    {
        const auto result =
            QByteArray::fromBase64Encoding(value.toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return result ? result.decoded : QByteArray();
    }

    void setError(QString* error, const QString& message)
    {
        if (error) {
            *error = message;
        }
    }
} // namespace

/**
 * Create an empty set of credentials with a new random challenge.
 */
Fido2KeyData Fido2KeyData::create()
{
    Fido2KeyData data;
    data.m_challenge = randomGen()->randomArray(ChallengeSize);
    return data;
}

Fido2KeyData Fido2KeyData::fromJson(const QByteArray& json, QString* error)
{
    const auto root = QJsonDocument::fromJson(json).object();
    if (root.isEmpty()) {
        setError(error, QCoreApplication::translate("Fido2KeyData", "Invalid authentication factor information"));
        return {};
    }

    const auto groups = root.value("Group").toArray();
    if (root.value("CompatVersion").toString() != CompatVersion || root.value("Comprehensive").toBool()
        || groups.size() != 1) {
        setError(error, QCoreApplication::translate("Fido2KeyData", "Unsupported authentication factor information"));
        return {};
    }

    Fido2KeyData data;
    const auto group = groups.first().toObject();
    data.m_challenge = decode(group.value("Challenge"));

    const auto factors = group.value("Factor").toArray();
    for (const auto& value : factors) {
        const auto factor = value.toObject();
        if (factor.value("TypeUUID").toString().toLower() != Fido2Es256Uuid
            || factor.value("KeyType").toString() != KeyTypeAesCbc) {
            setError(error, QCoreApplication::translate("Fido2KeyData", "Unsupported authentication factor type"));
            return {};
        }

        const Fido2Credential credential{factor.value("Name").toString(),
                                         decode(factor.value("CredentialID")),
                                         decode(factor.value("KeySalt")),
                                         decode(factor.value("WrappedKey"))};
        if (credential.id.isEmpty() || credential.keySalt.size() != KeySaltSize
            || credential.wrappedKey.size() != KeyPartSize) {
            setError(error, QCoreApplication::translate("Fido2KeyData", "Invalid FIDO2 credential"));
            return {};
        }
        data.m_credentials.append(credential);
    }

    if (!data.isValid()) {
        setError(error, QCoreApplication::translate("Fido2KeyData", "Incomplete authentication factor information"));
        return {};
    }
    return data;
}

QByteArray Fido2KeyData::toJson() const
{
    QJsonArray factors;
    for (const auto& credential : m_credentials) {
        factors.append(QJsonObject{{"Name", credential.name},
                                   {"TypeUUID", Fido2Es256Uuid},
                                   {"KeyType", KeyTypeAesCbc},
                                   {"KeySalt", encode(credential.keySalt)},
                                   {"WrappedKey", encode(credential.wrappedKey)},
                                   {"CredentialID", encode(credential.id)}});
    }

    const QJsonObject group{{"Challenge", encode(m_challenge)}, {"Factor", factors}};
    const QJsonObject root{{"CompatVersion", CompatVersion}, {"Group", QJsonArray{group}}};
    return QJsonDocument(root).toJson(QJsonDocument::Compact);
}

bool Fido2KeyData::isPresent(const QVariantMap& publicCustomData)
{
    return publicCustomData.contains(PublicCustomDataKey);
}

Fido2KeyData Fido2KeyData::load(const QVariantMap& publicCustomData, QString* error)
{
    return fromJson(publicCustomData.value(PublicCustomDataKey).toString().toUtf8(), error);
}

void Fido2KeyData::store(QVariantMap& publicCustomData) const
{
    publicCustomData.insert(PublicCustomDataKey, QString::fromUtf8(toJson()));
}

void Fido2KeyData::remove(QVariantMap& publicCustomData)
{
    publicCustomData.remove(PublicCustomDataKey);
}

bool Fido2KeyData::isValid() const
{
    return m_challenge.size() == ChallengeSize && !m_credentials.isEmpty();
}

/**
 * Input for the hmac-secret extension, shared by all credentials.
 */
QByteArray Fido2KeyData::challenge() const
{
    return m_challenge;
}

const QList<Fido2Credential>& Fido2KeyData::credentials() const
{
    return m_credentials;
}

QList<QByteArray> Fido2KeyData::credentialIds() const
{
    QList<QByteArray> ids;
    for (const auto& credential : m_credentials) {
        ids.append(credential.id);
    }
    return ids;
}

/**
 * Wrap the key part for a security key and add it to the list of credentials.
 *
 * @param name user visible name of the security key
 * @param credentialId FIDO2 credential id
 * @param hmacSecret hmac-secret output of the credential for \link challenge()
 * @param keyPart composite key part shared by all credentials
 * @return true on success
 */
bool Fido2KeyData::addCredential(const QString& name,
                                 const QByteArray& credentialId,
                                 const QByteArray& hmacSecret,
                                 const QByteArray& keyPart)
{
    if (credentialId.isEmpty() || hmacSecret.size() != KeyPartSize || keyPart.size() != KeyPartSize) {
        return false;
    }

    const auto keySalt = randomGen()->randomArray(KeySaltSize);
    auto wrappedKey = keyPart;
    SymmetricCipher cipher;
    if (!cipher.init(SymmetricCipher::Aes256_CBC_NoPadding, SymmetricCipher::Encrypt, hmacSecret, keySalt)
        || !cipher.finish(wrappedKey) || wrappedKey.size() != KeyPartSize) {
        return false;
    }

    m_credentials.append({name, credentialId, keySalt, wrappedKey});
    return true;
}

bool Fido2KeyData::removeCredential(const QByteArray& credentialId)
{
    return m_credentials.removeIf([&](const Fido2Credential& credential) { return credential.id == credentialId; }) > 0;
}

/**
 * Recover the key part from the hmac-secret output of a registered security key.
 *
 * The key part is not authenticated. A wrong hmac-secret results in a wrong key part,
 * which is detected when the database is decrypted.
 *
 * @return key part or an empty array if the credential is unknown
 */
QByteArray Fido2KeyData::unwrapKeyPart(const QByteArray& credentialId, const QByteArray& hmacSecret) const
{
    if (hmacSecret.size() != KeyPartSize) {
        return {};
    }

    for (const auto& credential : m_credentials) {
        if (credential.id != credentialId) {
            continue;
        }
        auto keyPart = credential.wrappedKey;
        SymmetricCipher cipher;
        if (cipher.init(SymmetricCipher::Aes256_CBC_NoPadding, SymmetricCipher::Decrypt, hmacSecret, credential.keySalt)
            && cipher.finish(keyPart)) {
            return keyPart;
        }
    }
    return {};
}
