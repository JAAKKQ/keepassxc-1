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

#ifndef KEEPASSXC_MOCKFIDO2_H
#define KEEPASSXC_MOCKFIDO2_H

#include "keys/drivers/Fido2.h"

#include <QHash>

/**
 * Simulated security keys. Installs itself as the FIDO2 driver while it exists.
 */
class MockFido2 : public Fido2
{
    Q_OBJECT

public:
    explicit MockFido2(const QString& pin);
    ~MockFido2() override;

    void connectDevice(const QByteArray& deviceSecret);
    void disconnectDevice();
    int hmacRequests() const;

    bool isAvailable() const override;
    bool platformHandlesPin() const override;
    Result createCredential(const QString& relyingPartyId,
                            const QString& name,
                            const QByteArray& salt,
                            const QList<QByteArray>& excludeIds,
                            const QString& pin,
                            Credential& credential,
                            QString* error = nullptr) override;
    Result getHmacSecret(const QString& relyingPartyId,
                         const QList<QByteArray>& credentialIds,
                         const QByteArray& salt,
                         const QString& pin,
                         QByteArray& hmacSecret,
                         QString* error = nullptr) override;

private:
    QByteArray computeHmacSecret(const QByteArray& credentialId, const QByteArray& salt) const;

    QString m_pin;
    QByteArray m_device;
    QHash<QByteArray, QByteArray> m_credentials;
    int m_hmacRequests = 0;
};

#endif // KEEPASSXC_MOCKFIDO2_H
