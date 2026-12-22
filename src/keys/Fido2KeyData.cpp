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

const QString Fido2KeyData::PublicCustomDataKey = QStringLiteral("KPXC_FIDO2");
const QString Fido2KeyData::DefaultRelyingPartyId = QStringLiteral("keepassxc.org");

namespace
{
    constexpr int GcmTagSize = 16;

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
 * Create an empty set of credentials with a new random salt.
 */
Fido2KeyData Fido2KeyData::create()
{
    Fido2KeyData data;
    data.m_relyingPartyId = DefaultRelyingPartyId;
    data.m_salt = randomGen()->randomArray(SaltSize);
    return data;
}

Fido2KeyData Fido2KeyData::fromJson(const QByteArray& json, QString* error)
{
    const auto root = QJsonDocument::fromJson(json).object();
    if (root.isEmpty()) {
        setError(error, QCoreApplication::translate("Fido2KeyData", "Invalid FIDO2 key information"));
        return {};
    }
    if (root.value("version").toInt() != Version) {
        setError(error, QCoreApplication::translate("Fido2KeyData", "Unsupported FIDO2 key information version"));
        return {};
    }

    Fido2KeyData data;
    data.m_relyingPartyId = root.value("rpId").toString();
    data.m_salt = decode(root.value("salt"));

    const auto credentials = root.value("credentials").toArray();
    for (const auto& value : credentials) {
        const auto object = value.toObject();
        Fido2Credential credential{object.value("name").toString(),
                                   decode(object.value("id")),
                                   decode(object.value("nonce")),
                                   decode(object.value("wrappedSecret"))};
        if (credential.id.isEmpty()
            || credential.nonce.size() != SymmetricCipher::defaultIvSize(SymmetricCipher::Aes256_GCM)
            || credential.wrappedSecret.size() != SecretSize + GcmTagSize) {
            setError(error, QCoreApplication::translate("Fido2KeyData", "Invalid FIDO2 credential"));
            return {};
        }
        data.m_credentials.append(credential);
    }

    if (!data.isValid()) {
        setError(error, QCoreApplication::translate("Fido2KeyData", "Incomplete FIDO2 key information"));
        return {};
    }
    return data;
}

QByteArray Fido2KeyData::toJson() const
{
    QJsonArray credentials;
    for (const auto& credential : m_credentials) {
        credentials.append(QJsonObject{{"name", credential.name},
                                       {"id", encode(credential.id)},
                                       {"nonce", encode(credential.nonce)},
                                       {"wrappedSecret", encode(credential.wrappedSecret)}});
    }

    const QJsonObject root{
        {"version", Version}, {"rpId", m_relyingPartyId}, {"salt", encode(m_salt)}, {"credentials", credentials}};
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
    return !m_relyingPartyId.isEmpty() && m_salt.size() == SaltSize && !m_credentials.isEmpty();
}

QString Fido2KeyData::relyingPartyId() const
{
    return m_relyingPartyId;
}

QByteArray Fido2KeyData::salt() const
{
    return m_salt;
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
 * Wrap the database secret for a security key and add it to the list of credentials.
 *
 * @param name user visible name of the security key
 * @param credentialId FIDO2 credential id
 * @param hmacSecret hmac-secret output of the credential for \link salt()
 * @param databaseSecret secret shared by all credentials
 * @return true on success
 */
bool Fido2KeyData::addCredential(const QString& name,
                                 const QByteArray& credentialId,
                                 const QByteArray& hmacSecret,
                                 const QByteArray& databaseSecret)
{
    if (credentialId.isEmpty() || hmacSecret.size() != SecretSize || databaseSecret.size() != SecretSize) {
        return false;
    }

    const auto nonce = randomGen()->randomArray(SymmetricCipher::defaultIvSize(SymmetricCipher::Aes256_GCM));
    auto wrappedSecret = databaseSecret;
    SymmetricCipher cipher;
    if (!cipher.init(SymmetricCipher::Aes256_GCM, SymmetricCipher::Encrypt, hmacSecret, nonce)
        || !cipher.finish(wrappedSecret)) {
        return false;
    }

    m_credentials.append({name, credentialId, nonce, wrappedSecret});
    return true;
}

bool Fido2KeyData::removeCredential(const QByteArray& credentialId)
{
    return m_credentials.removeIf([&](const Fido2Credential& credential) { return credential.id == credentialId; }) > 0;
}

/**
 * Recover the database secret from the hmac-secret output of any registered key.
 *
 * Authenticators may omit the credential id from their response, so the matching
 * credential is found by authenticated decryption instead.
 *
 * @return database secret or an empty array if no credential matches
 */
QByteArray Fido2KeyData::unwrapSecret(const QByteArray& hmacSecret) const
{
    if (hmacSecret.size() != SecretSize) {
        return {};
    }

    for (const auto& credential : m_credentials) {
        auto secret = credential.wrappedSecret;
        SymmetricCipher cipher;
        if (cipher.init(SymmetricCipher::Aes256_GCM, SymmetricCipher::Decrypt, hmacSecret, credential.nonce)
            && cipher.finish(secret) && secret.size() == SecretSize) {
            return secret;
        }
    }
    return {};
}
