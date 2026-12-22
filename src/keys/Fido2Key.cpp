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

#include "Fido2Key.h"

#include "core/AsyncTask.h"
#include "crypto/CryptoHash.h"
#include "crypto/Random.h"
#include "keys/drivers/Fido2.h"

QUuid Fido2Key::UUID("5d7a3c0e-2f0b-4b0c-9a55-0c1f6a1f7a52");

Fido2Key::Fido2Key(const Fido2KeyData& data, const QString& pin)
    : ChallengeResponseKey(UUID)
    , m_data(data)
    , m_pin(pin)
{
}

/**
 * Create a key with a new random database secret and no registered security keys.
 */
QSharedPointer<Fido2Key> Fido2Key::create()
{
    auto key = QSharedPointer<Fido2Key>::create(Fido2KeyData::create());
    const auto secret = randomGen()->randomArray(Fido2KeyData::SecretSize);
    key->m_secret.assign(secret.begin(), secret.end());
    return key;
}

QByteArray Fido2Key::rawKey() const
{
    return {m_response.data(), static_cast<int>(m_response.size())};
}

/**
 * Compute HMAC-SHA256(database secret, challenge), asking for a security key if needed.
 */
bool Fido2Key::challenge(const QByteArray& challenge)
{
    m_response.clear();
    if (!isUnlocked() && !unlock()) {
        return false;
    }

    setError({});
    const auto response =
        CryptoHash::hmac(challenge, QByteArray(m_secret.data(), static_cast<int>(m_secret.size())), CryptoHash::Sha256);
    m_response.assign(response.begin(), response.end());
    return true;
}

/**
 * Recover the database secret using any of the registered security keys.
 */
bool Fido2Key::unlock()
{
    if (!m_data.isValid()) {
        setError(Fido2::tr("The database does not contain valid FIDO2 key information."));
        return false;
    }

    QByteArray hmacSecret;
    QString error;
    const auto result = AsyncTask::runAndWaitForFuture([&] {
        return Fido2::instance()->getHmacSecret(
            m_data.relyingPartyId(), m_data.credentialIds(), m_data.salt(), m_pin, hmacSecret, &error);
    });
    m_pin.clear();

    if (result != Fido2::Result::Success) {
        setError(error.isEmpty() ? Fido2::resultMessage(result) : error);
        return false;
    }

    const auto secret = m_data.unwrapSecret(hmacSecret);
    if (secret.isEmpty()) {
        setError(Fido2::tr("The security key could not decrypt the database secret."));
        return false;
    }
    m_secret.assign(secret.begin(), secret.end());
    return true;
}

bool Fido2Key::isUnlocked() const
{
    return !m_secret.empty();
}

void Fido2Key::setPin(const QString& pin)
{
    m_pin = pin;
}

const Fido2KeyData& Fido2Key::data() const
{
    return m_data;
}

/**
 * Register an additional security key. The key must be unlocked.
 */
bool Fido2Key::registerSecurityKey(const QString& name, const QString& pin, QString* error)
{
    if (!isUnlocked()) {
        return false;
    }

    Fido2::Credential credential;
    QString message;
    const auto result = AsyncTask::runAndWaitForFuture([&] {
        return Fido2::instance()->createCredential(
            m_data.relyingPartyId(), name, m_data.salt(), m_data.credentialIds(), pin, credential, &message);
    });

    if (result == Fido2::Result::Success
        && m_data.addCredential(name,
                                credential.id,
                                credential.hmacSecret,
                                QByteArray(m_secret.data(), static_cast<int>(m_secret.size())))) {
        return true;
    }
    if (error) {
        *error = message.isEmpty() ? Fido2::resultMessage(result) : message;
    }
    return false;
}

/**
 * Remove a security key. This does not change the database secret, a copy of the
 * database made before the removal can still be opened with the removed key.
 */
bool Fido2Key::removeSecurityKey(const QByteArray& credentialId)
{
    return m_data.removeCredential(credentialId);
}

QSharedPointer<Fido2Key> Fido2Key::clone() const
{
    auto key = QSharedPointer<Fido2Key>::create(m_data);
    key->m_secret = m_secret;
    return key;
}

/**
 * The database secret is not part of the serialized data. Like other hardware keys,
 * the security key is still required after restoring the key, e.g. for Quick Unlock.
 */
QByteArray Fido2Key::serialize() const
{
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream << uuid().toRfc4122() << m_data.toJson();
    return data;
}

void Fido2Key::deserialize(const QByteArray& data)
{
    QDataStream stream(data);
    QByteArray uuidData;
    stream >> uuidData;
    if (uuid().toRfc4122() == uuidData) {
        QByteArray json;
        stream >> json;
        m_data = Fido2KeyData::fromJson(json);
        m_secret.clear();
        m_response.clear();
    }
}
