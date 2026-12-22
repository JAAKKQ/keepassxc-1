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

#ifndef KEEPASSXC_FIDO2KEYDATA_H
#define KEEPASSXC_FIDO2KEYDATA_H

#include <QByteArray>
#include <QList>
#include <QString>
#include <QVariantMap>

struct Fido2Credential
{
    QString name;
    QByteArray id;
    QByteArray nonce;
    QByteArray wrappedSecret;
};

/**
 * Public description of the FIDO2 credentials that can unlock a database.
 *
 * A random database secret is encrypted (wrapped) once per registered security
 * key, using the output of the hmac-secret extension of that key. Any one of the
 * registered keys can therefore recover the same database secret.
 *
 * Nothing in this structure is confidential. It is stored as JSON in the public
 * custom data of the KDBX 4 header, which is authenticated by the header HMAC.
 */
class Fido2KeyData
{
public:
    static const QString PublicCustomDataKey;
    static const QString DefaultRelyingPartyId;
    static constexpr int Version = 1;
    static constexpr int SecretSize = 32;
    static constexpr int SaltSize = 32;

    static Fido2KeyData create();
    static Fido2KeyData fromJson(const QByteArray& json, QString* error = nullptr);
    QByteArray toJson() const;

    static bool isPresent(const QVariantMap& publicCustomData);
    static Fido2KeyData load(const QVariantMap& publicCustomData, QString* error = nullptr);
    void store(QVariantMap& publicCustomData) const;
    static void remove(QVariantMap& publicCustomData);

    bool isValid() const;
    QString relyingPartyId() const;
    QByteArray salt() const;

    const QList<Fido2Credential>& credentials() const;
    QList<QByteArray> credentialIds() const;
    bool addCredential(const QString& name,
                       const QByteArray& credentialId,
                       const QByteArray& hmacSecret,
                       const QByteArray& databaseSecret);
    bool removeCredential(const QByteArray& credentialId);

    QByteArray unwrapSecret(const QByteArray& hmacSecret) const;

private:
    QString m_relyingPartyId;
    QByteArray m_salt;
    QList<Fido2Credential> m_credentials;
};

#endif // KEEPASSXC_FIDO2KEYDATA_H
