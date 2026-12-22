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
 * Create a key with a new random key part and no registered security keys.
 */
QSharedPointer<Fido2Key> Fido2Key::create()
{
    auto key = QSharedPointer<Fido2Key>::create(Fido2KeyData::create());
    const auto keyPart = randomGen()->randomArray(Fido2KeyData::KeyPartSize);
    key->m_keyPart.assign(keyPart.begin(), keyPart.end());
    return key;
}

QByteArray Fido2Key::rawKey() const
{
    return {m_keyPart.data(), static_cast<int>(m_keyPart.size())};
}

/**
 * Make sure the key part is available, asking for a security key if needed.
 *
 * The key part does not depend on the challenge. The security key is challenged with the
 * value stored next to the credentials instead, which allows saving without it.
 */
bool Fido2Key::challenge(const QByteArray& challenge)
{
    Q_UNUSED(challenge)
    if (!isUnlocked() && !unlock()) {
        return false;
    }
    setError({});
    return true;
}

/**
 * Recover the key part using any of the registered security keys.
 */
bool Fido2Key::unlock()
{
    if (!m_data.isValid()) {
        setError(Fido2::tr("The database does not contain valid FIDO2 key information."));
        return false;
    }

    Fido2::Credential credential;
    QString error;
    const auto result = AsyncTask::runAndWaitForFuture([&] {
        return Fido2::instance()->getHmacSecret(
            Fido2KeyData::RelyingPartyId, m_data.credentialIds(), m_data.challenge(), m_pin, credential, &error);
    });
    m_pin.clear();

    if (result != Fido2::Result::Success) {
        setError(error.isEmpty() ? Fido2::resultMessage(result) : error);
        return false;
    }

    const auto keyPart = m_data.unwrapKeyPart(credential.id, credential.hmacSecret);
    if (keyPart.isEmpty()) {
        setError(Fido2::resultMessage(Fido2::Result::NoCredential));
        return false;
    }
    m_keyPart.assign(keyPart.begin(), keyPart.end());
    return true;
}

bool Fido2Key::isUnlocked() const
{
    return !m_keyPart.empty();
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
            Fido2KeyData::RelyingPartyId, name, m_data.challenge(), m_data.credentialIds(), pin, credential, &message);
    });

    if (result == Fido2::Result::Success
        && m_data.addCredential(name, credential.id, credential.hmacSecret, rawKey())) {
        return true;
    }
    if (error) {
        *error = message.isEmpty() ? Fido2::resultMessage(result) : message;
    }
    return false;
}

/**
 * Remove a security key. This does not change the key part, a copy of the
 * database made before the removal can still be opened with the removed key.
 */
bool Fido2Key::removeSecurityKey(const QByteArray& credentialId)
{
    return m_data.removeCredential(credentialId);
}

QSharedPointer<Fido2Key> Fido2Key::clone() const
{
    auto key = QSharedPointer<Fido2Key>::create(m_data);
    key->m_keyPart = m_keyPart;
    return key;
}

/**
 * The key part is not part of the serialized data. Like other hardware keys,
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
        m_keyPart.clear();
    }
}
