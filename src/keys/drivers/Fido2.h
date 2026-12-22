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

#ifndef KEEPASSXC_FIDO2_H
#define KEEPASSXC_FIDO2_H

#include <QByteArray>
#include <QList>
#include <QMutex>
#include <QObject>
#include <QString>

/**
 * Access to FIDO2 security keys that support the hmac-secret extension.
 *
 * All operations block until the user interacted with the security key and should
 * not be called from the GUI thread. User verification is always requested since
 * the hmac-secret output of a credential differs with and without it.
 */
class Fido2 : public QObject
{
    Q_OBJECT

public:
    enum class Result
    {
        Success,
        Error,
        NoDevice,
        NoCredential,
        PinRequired,
        PinInvalid,
        Canceled
    };

    struct Credential
    {
        QByteArray id;
        QByteArray hmacSecret;
    };

    static Fido2* instance();
    static void setInstance(Fido2* instance);
    ~Fido2() override = default;

    virtual bool isAvailable() const;
    virtual bool platformHandlesPin() const;

    virtual Result createCredential(const QString& relyingPartyId,
                                    const QString& name,
                                    const QByteArray& salt,
                                    const QList<QByteArray>& excludeIds,
                                    const QString& pin,
                                    Credential& credential,
                                    QString* error = nullptr);
    virtual Result getHmacSecret(const QString& relyingPartyId,
                                 const QList<QByteArray>& credentialIds,
                                 const QByteArray& salt,
                                 const QString& pin,
                                 Credential& credential,
                                 QString* error = nullptr);

    static QString resultMessage(Result result);

signals:
    /**
     * Emitted before/after an operation that requires touching the security key
     */
    void interactionStarted();
    void interactionCompleted();

protected:
    explicit Fido2(QObject* parent = nullptr);

private:
    static Fido2* s_instance;
    QMutex m_mutex;

    Q_DISABLE_COPY(Fido2)
};

#endif // KEEPASSXC_FIDO2_H
