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

#include "MockFido2.h"

#include "crypto/CryptoHash.h"
#include "crypto/Random.h"

MockFido2::MockFido2(const QString& pin)
    : m_pin(pin)
{
    setInstance(this);
}

MockFido2::~MockFido2()
{
    setInstance(nullptr);
}

void MockFido2::connectDevice(const QByteArray& deviceSecret)
{
    m_device = deviceSecret;
}

void MockFido2::disconnectDevice()
{
    m_device.clear();
}

int MockFido2::hmacRequests() const
{
    return m_hmacRequests;
}

bool MockFido2::isAvailable() const
{
    return true;
}

bool MockFido2::platformHandlesPin() const
{
    return m_pin.isEmpty();
}

Fido2::Result MockFido2::createCredential(const QString& relyingPartyId,
                                          const QString& name,
                                          const QByteArray& salt,
                                          const QList<QByteArray>& excludeIds,
                                          const QString& pin,
                                          Credential& credential,
                                          QString* error)
{
    Q_UNUSED(relyingPartyId)
    Q_UNUSED(name)
    Q_UNUSED(error)
    if (m_device.isEmpty()) {
        return Result::NoDevice;
    }
    if (pin != m_pin) {
        return Result::PinInvalid;
    }
    for (const auto& id : excludeIds) {
        if (m_credentials.value(id) == m_device) {
            return Result::Error;
        }
    }

    credential.id = randomGen()->randomArray(48);
    m_credentials.insert(credential.id, m_device);
    credential.hmacSecret = computeHmacSecret(credential.id, salt);
    return Result::Success;
}

Fido2::Result MockFido2::getHmacSecret(const QString& relyingPartyId,
                                       const QList<QByteArray>& credentialIds,
                                       const QByteArray& salt,
                                       const QString& pin,
                                       Credential& credential,
                                       QString* error)
{
    Q_UNUSED(relyingPartyId)
    Q_UNUSED(error)
    ++m_hmacRequests;
    if (m_device.isEmpty()) {
        return Result::NoDevice;
    }
    if (pin != m_pin) {
        return Result::PinInvalid;
    }
    for (const auto& id : credentialIds) {
        if (m_credentials.value(id) == m_device) {
            credential = {id, computeHmacSecret(id, salt)};
            return Result::Success;
        }
    }
    return Result::NoCredential;
}

QByteArray MockFido2::computeHmacSecret(const QByteArray& credentialId, const QByteArray& salt) const
{
    return CryptoHash::hmac(salt, m_device + credentialId, CryptoHash::Sha256);
}
