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

#ifndef KEEPASSXC_FIDO2KEY_H
#define KEEPASSXC_FIDO2KEY_H

#include "ChallengeResponseKey.h"
#include "Fido2KeyData.h"

/**
 * Challenge-response key backed by one of several FIDO2 security keys.
 *
 * The database secret is recovered from a security key once and kept in memory, so
 * that saving the database does not require touching the security key again.
 */
class Fido2Key : public ChallengeResponseKey
{
public:
    explicit Fido2Key(const Fido2KeyData& data = {}, const QString& pin = {});
    ~Fido2Key() override = default;

    static QSharedPointer<Fido2Key> create();

    QByteArray rawKey() const override;
    bool challenge(const QByteArray& challenge) override;

    bool unlock();
    bool isUnlocked() const;
    void setPin(const QString& pin);

    const Fido2KeyData& data() const;
    bool registerSecurityKey(const QString& name, const QString& pin, QString* error = nullptr);
    bool removeSecurityKey(const QByteArray& credentialId);

    QSharedPointer<Fido2Key> clone() const;

    QByteArray serialize() const override;
    void deserialize(const QByteArray& data) override;

    static QUuid UUID;

private:
    Q_DISABLE_COPY(Fido2Key);

    Fido2KeyData m_data;
    QString m_pin;
    Botan::secure_vector<char> m_secret;
    Botan::secure_vector<char> m_response;
};

#endif // KEEPASSXC_FIDO2KEY_H
