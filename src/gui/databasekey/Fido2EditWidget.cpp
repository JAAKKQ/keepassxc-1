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

#include "Fido2EditWidget.h"

#include "ui_Fido2EditWidget.h"
#include "ui_KeyComponentWidget.h"

#include "gui/MessageBox.h"
#include "keys/CompositeKey.h"
#include "keys/Fido2Key.h"
#include "keys/drivers/Fido2.h"

#include <QInputDialog>

Fido2EditWidget::Fido2EditWidget(QWidget* parent)
    : KeyComponentWidget(parent)
    , m_compUi(new Ui::Fido2EditWidget())
{
    initComponent();
    // Adding security keys after removing all of them must create a new database secret
    connect(this, &KeyComponentWidget::componentRemovalRequested, this, [this] { m_currentKey.reset(); });
}

Fido2EditWidget::~Fido2EditWidget() = default;

/**
 * Set the key currently used by the database, nullptr if there is none.
 */
void Fido2EditWidget::setKey(const QSharedPointer<Fido2Key>& key)
{
    m_currentKey = key;
}

bool Fido2EditWidget::addToCompositeKey(QSharedPointer<CompositeKey> key)
{
    if (!m_editedKey || !m_editedKey->data().isValid()) {
        return false;
    }
    key->addChallengeResponseKey(m_editedKey->clone());
    return true;
}

bool Fido2EditWidget::validate(QString& errorMessage) const
{
    if (!m_editedKey || !m_editedKey->data().isValid()) {
        errorMessage = tr("You must register at least one security key.");
        return false;
    }
    return true;
}

QWidget* Fido2EditWidget::componentEditWidget()
{
    m_compEditWidget = new QWidget();
    m_compUi->setupUi(m_compEditWidget);
    return m_compEditWidget;
}

void Fido2EditWidget::initComponentEditWidget(QWidget* widget)
{
    Q_UNUSED(widget);
    Q_ASSERT(m_compEditWidget);

    m_editedKey = m_currentKey ? m_currentKey->clone() : Fido2Key::create();

    connect(m_compUi->registerKeyButton, &QPushButton::clicked, this, &Fido2EditWidget::registerSecurityKey);
    connect(m_compUi->unregisterKeyButton, &QPushButton::clicked, this, &Fido2EditWidget::removeSecurityKey);
    connect(m_compUi->securityKeysListWidget, &QListWidget::itemSelectionChanged, this, [this] {
        m_compUi->unregisterKeyButton->setEnabled(!m_compUi->securityKeysListWidget->selectedItems().isEmpty());
    });
    updateSecurityKeys();
}

void Fido2EditWidget::initComponent()
{
    // These need to be set in total for each credential type for translation purposes
    m_ui->groupBox->setTitle(tr("FIDO2 Security Keys"));
    m_ui->addButton->setText(tr("Add FIDO2 Security Keys"));
    m_ui->changeButton->setText(tr("Change FIDO2 Security Keys"));
    m_ui->removeButton->setText(tr("Remove FIDO2 Security Keys"));
    m_ui->changeOrRemoveLabel->setText(tr("FIDO2 security keys set, click to change or remove"));

    m_ui->componentDescription->setText(
        tr("<p>Protect your database with one or more FIDO2 security keys that support the hmac-secret extension. "
           "Any one of the registered security keys can unlock the database.</p>"));
}

void Fido2EditWidget::registerSecurityKey()
{
    bool ok = false;
    const auto name = QInputDialog::getText(this,
                                            tr("Register Security Key"),
                                            tr("Name of the security key:"),
                                            QLineEdit::Normal,
                                            tr("Security Key %1").arg(m_editedKey->data().credentials().size() + 1),
                                            &ok)
                          .trimmed();
    if (!ok || name.isEmpty()) {
        return;
    }

    QString pin;
    if (!Fido2::instance()->platformHandlesPin()) {
        pin = QInputDialog::getText(
            this, tr("Register Security Key"), tr("PIN of the security key:"), QLineEdit::Password, {}, &ok);
        if (!ok) {
            return;
        }
    }

    m_compUi->statusLabel->setText(tr("Please touch your security key when it blinks. This is required twice."));
    // Prevent changes while waiting for the security key. The Windows dialog is modal to
    // the active window already, which must stay enabled to be found by the platform.
    const bool blockWindow = !Fido2::instance()->platformHandlesPin();
    const QPointer<Fido2EditWidget> self(this);
    const QPointer<QWidget> topLevel(window());
    const auto key = m_editedKey;
    topLevel->setEnabled(!blockWindow);
    QString error;
    const bool registered = key->registerSecurityKey(name, pin, &error);
    if (topLevel) {
        topLevel->setEnabled(true);
    }
    if (!self) {
        return;
    }

    updateSecurityKeys();
    if (!registered) {
        MessageBox::critical(this, tr("Failed to register security key"), error, MessageBox::Ok);
    }
}

void Fido2EditWidget::removeSecurityKey()
{
    const auto items = m_compUi->securityKeysListWidget->selectedItems();
    if (items.isEmpty()) {
        return;
    }

    const auto result = MessageBox::warning(
        this,
        tr("Remove security key?"),
        tr("The security key \"%1\" will no longer unlock this database, but it can still unlock existing copies and "
           "backups.\n\nIf the security key was lost or stolen, remove all FIDO2 security keys and register the "
           "remaining ones again. This creates a new secret for the database.")
            .arg(items.first()->text()),
        MessageBox::Remove | MessageBox::Cancel,
        MessageBox::Cancel);
    if (result == MessageBox::Remove) {
        m_editedKey->removeSecurityKey(items.first()->data(Qt::UserRole).toByteArray());
        updateSecurityKeys();
    }
}

void Fido2EditWidget::updateSecurityKeys()
{
    if (!m_compEditWidget) {
        return;
    }

    m_compUi->securityKeysListWidget->clear();
    const auto& credentials = m_editedKey->data().credentials();
    for (const auto& credential : credentials) {
        auto* item = new QListWidgetItem(credential.name, m_compUi->securityKeysListWidget);
        item->setData(Qt::UserRole, credential.id);
    }

    m_compUi->statusLabel->setText(credentials.size() < 2
                                       ? tr("Register at least two security keys. You will permanently lose access to "
                                            "your database if you lose the only one.")
                                       : QString());
}
