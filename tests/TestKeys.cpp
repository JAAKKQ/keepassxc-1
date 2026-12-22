/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *  Copyright (C) 2011 Felix Geyer <debfx@fobos.de>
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

#include "TestKeys.h"

#include <QBuffer>
#include <QRegularExpression>
#include <QTest>

#include "config-keepassx-tests.h"

#include "core/Database.h"
#include "core/Metadata.h"
#include "crypto/Crypto.h"
#include "crypto/CryptoHash.h"
#include "crypto/kdf/AesKdf.h"
#include "format/KeePass2.h"
#include "format/KeePass2Reader.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/Fido2Key.h"
#include "keys/FileKey.h"
#include "keys/PasswordKey.h"
#include "mock/MockChallengeResponseKey.h"
#include "mock/MockFido2.h"

QTEST_GUILESS_MAIN(TestKeys)
Q_DECLARE_METATYPE(FileKey::Type);

void TestKeys::initTestCase()
{
    QVERIFY(Crypto::init());
    QLocale::setDefault(QLocale::c());
}

void TestKeys::testComposite()
{
    auto compositeKey1 = QSharedPointer<CompositeKey>::create();
    auto passwordKey1 = QSharedPointer<PasswordKey>::create();
    auto passwordKey2 = QSharedPointer<PasswordKey>::create("test");

    // make sure that addKey() creates a copy of the keys
    compositeKey1->addKey(passwordKey1);
    compositeKey1->addKey(passwordKey2);

    AesKdf kdf;
    kdf.setRounds(1);
    QByteArray transformed1;
    QVERIFY(compositeKey1->transform(kdf, transformed1));
    QCOMPARE(transformed1.size(), 32);

    QScopedPointer<CompositeKey> compositeKey3(new CompositeKey());
    QScopedPointer<CompositeKey> compositeKey4(new CompositeKey());

    // test clear()
    compositeKey3->addKey(QSharedPointer<PasswordKey>::create("test"));
    compositeKey3->clear();
    QCOMPARE(compositeKey3->rawKey(), compositeKey4->rawKey());

    // Test serialization
    auto data = compositeKey1->serialize();
    compositeKey3->deserialize(data);
    QCOMPARE(compositeKey1->rawKey(), compositeKey3->rawKey());
}

void TestKeys::testFileKey()
{
    QFETCH(FileKey::Type, type);
    QFETCH(QString, keyExt);
    QFETCH(bool, fileKeyOk);

    QString name = QString("FileKey").append(QTest::currentDataTag());

    KeePass2Reader reader;

    QString dbFilename = QString("%1/%2.kdbx").arg(QString(KEEPASSX_TEST_DATA_DIR), name);
    QString keyFilename = QString("%1/%2.%3").arg(QString(KEEPASSX_TEST_DATA_DIR), name, keyExt);

    auto compositeKey = QSharedPointer<CompositeKey>::create();
    auto fileKey = QSharedPointer<FileKey>::create();
    QString error;
    QVERIFY(fileKey->load(keyFilename, &error) == fileKeyOk);
    QVERIFY(error.isEmpty() == fileKeyOk);
    QCOMPARE(fileKey->type(), type);

    // Test for same behaviour on code path without error parameter
    auto fileKeyNoErrorParam = QSharedPointer<FileKey>::create();
    QVERIFY(fileKeyNoErrorParam->load(keyFilename) == fileKeyOk);
    QCOMPARE(fileKeyNoErrorParam->type(), type);

    QCOMPARE(fileKey->rawKey(), fileKeyNoErrorParam->rawKey());

    if (!fileKeyOk) {
        return;
    }

    QCOMPARE(fileKey->rawKey().size(), 32);

    compositeKey->addKey(fileKey);

    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->open(dbFilename, compositeKey, nullptr));
    QVERIFY(!reader.hasError());
    QCOMPARE(db->metadata()->name(), QString("%1 Database").arg(name));
}

// clang-format off
void TestKeys::testFileKey_data()
{
    QTest::addColumn<FileKey::Type>("type");
    QTest::addColumn<QString>("keyExt");
    QTest::addColumn<bool>("fileKeyOk");
    QTest::newRow("Xml")             << FileKey::KeePass2XML    << QString("key")  << true;
    QTest::newRow("XmlBrokenBase64") << FileKey::KeePass2XML    << QString("key")  << false;
    QTest::newRow("XmlV2")           << FileKey::KeePass2XMLv2  << QString("keyx") << true;
    QTest::newRow("XmlV2HashFail")   << FileKey::KeePass2XMLv2  << QString("keyx") << false;
    QTest::newRow("XmlV2BrokenHex")  << FileKey::KeePass2XMLv2  << QString("keyx") << false;
    QTest::newRow("Binary")          << FileKey::FixedBinary    << QString("key")  << true;
    QTest::newRow("Hex")             << FileKey::FixedBinaryHex << QString("key")  << true;
    QTest::newRow("Hashed")          << FileKey::Hashed         << QString("key")  << true;
}
// clang-format on

void TestKeys::testCreateFileKey()
{
    QBuffer keyBuffer1;
    keyBuffer1.open(QBuffer::ReadWrite);

    FileKey::createRandom(&keyBuffer1, 128);
    QCOMPARE(keyBuffer1.size(), 128);

    QBuffer keyBuffer2;
    keyBuffer2.open(QBuffer::ReadWrite);
    FileKey::createRandom(&keyBuffer2, 64);
    QCOMPARE(keyBuffer2.size(), 64);
}

void TestKeys::testCreateAndOpenFileKey()
{
    const QString dbName("testCreateFileKey database");

    QBuffer keyBuffer;
    keyBuffer.open(QBuffer::ReadWrite);

    FileKey::createRandom(&keyBuffer);
    keyBuffer.reset();

    auto fileKey = QSharedPointer<FileKey>::create();
    QVERIFY(fileKey->load(&keyBuffer));
    auto compositeKey = QSharedPointer<CompositeKey>::create();
    compositeKey->addKey(fileKey);

    QScopedPointer<Database> dbOrg(new Database());
    QVERIFY(dbOrg->setKey(compositeKey));
    dbOrg->metadata()->setName(dbName);

    QBuffer dbBuffer;
    dbBuffer.open(QBuffer::ReadWrite);

    KeePass2Writer writer;
    writer.writeDatabase(&dbBuffer, dbOrg.data());
    bool writeSuccess = writer.writeDatabase(&dbBuffer, dbOrg.data());
    if (writer.hasError()) {
        QFAIL(writer.errorString().toUtf8().constData());
    }
    QVERIFY(writeSuccess);
    dbBuffer.reset();

    KeePass2Reader reader;
    auto dbRead = QSharedPointer<Database>::create();
    reader.readDatabase(&dbBuffer, compositeKey, dbRead.data());
    if (reader.hasError()) {
        QFAIL(reader.errorString().toUtf8().constData());
    }
    QVERIFY(dbRead);
    QCOMPARE(dbRead->metadata()->name(), dbName);
}

void TestKeys::testFileKeyHash()
{
    QBuffer keyBuffer;
    keyBuffer.open(QBuffer::ReadWrite);

    FileKey::createRandom(&keyBuffer);

    CryptoHash cryptoHash(CryptoHash::Sha256);
    cryptoHash.addData(keyBuffer.data());

    FileKey fileKey;
    fileKey.load(&keyBuffer);

    QCOMPARE(fileKey.rawKey(), cryptoHash.result());
}

void TestKeys::testFileKeyError()
{
    bool result;
    QString errorMsg;
    const QString fileName(QString(KEEPASSX_TEST_DATA_DIR).append("/does/not/exist"));

    FileKey fileKey;
    result = fileKey.load(fileName, &errorMsg);
    QVERIFY(!result);
    QVERIFY(!errorMsg.isEmpty());
    errorMsg = "";

    result = FileKey::create(fileName, &errorMsg);
    QVERIFY(!result);
    QVERIFY(!errorMsg.isEmpty());
    errorMsg = "";
}

void TestKeys::benchmarkTransformKey()
{
    QByteArray env = qgetenv("BENCHMARK");

    if (env.isEmpty() || env == "0" || env == "no") {
        QSKIP("Benchmark skipped. Set env variable BENCHMARK=1 to enable.");
    }

    auto pwKey = QSharedPointer<PasswordKey>::create();
    pwKey->setPassword("password");
    auto compositeKey = QSharedPointer<CompositeKey>::create();
    compositeKey->addKey(pwKey);

    QByteArray seed(32, '\x4B');

    QByteArray result;
    AesKdf kdf;
    kdf.setSeed(seed);
    kdf.setRounds(1e6);

    QBENCHMARK
    {
        Q_UNUSED(!compositeKey->transform(kdf, result));
    };
}

void TestKeys::testCompositeKeyComponents()
{
    auto passwordKeyEnc = QSharedPointer<PasswordKey>::create("password");
    auto fileKeyEnc = QSharedPointer<FileKey>::create();
    QString error;
    fileKeyEnc->load(QString("%1/%2").arg(QString(KEEPASSX_TEST_DATA_DIR), "FileKeyHashed.key"), &error);
    if (!error.isEmpty()) {
        QFAIL(qPrintable(error));
    }
    auto challengeResponseKeyEnc = QSharedPointer<MockChallengeResponseKey>::create(QByteArray(16, 0x10));

    auto compositeKeyEnc = QSharedPointer<CompositeKey>::create();
    compositeKeyEnc->addKey(passwordKeyEnc);
    compositeKeyEnc->addKey(fileKeyEnc);
    compositeKeyEnc->addChallengeResponseKey(challengeResponseKeyEnc);

    auto db1 = QSharedPointer<Database>::create();
    db1->setKey(compositeKeyEnc);

    KeePass2Writer writer;
    QBuffer buffer;
    buffer.open(QBuffer::ReadWrite);
    QVERIFY(writer.writeDatabase(&buffer, db1.data()));

    buffer.seek(0);
    auto db2 = QSharedPointer<Database>::create();
    KeePass2Reader reader;
    auto compositeKeyDec1 = QSharedPointer<CompositeKey>::create();

    // try decryption and subsequently add key components until decryption is successful
    QVERIFY(!reader.readDatabase(&buffer, compositeKeyDec1, db2.data()));
    QVERIFY(reader.hasError());

    compositeKeyDec1->addKey(passwordKeyEnc);
    buffer.seek(0);
    QVERIFY(!reader.readDatabase(&buffer, compositeKeyDec1, db2.data()));
    QVERIFY(reader.hasError());

    compositeKeyDec1->addKey(fileKeyEnc);
    buffer.seek(0);
    QVERIFY(!reader.readDatabase(&buffer, compositeKeyDec1, db2.data()));
    QVERIFY(reader.hasError());

    compositeKeyDec1->addChallengeResponseKey(challengeResponseKeyEnc);
    buffer.seek(0);
    QVERIFY(reader.readDatabase(&buffer, compositeKeyDec1, db2.data()));
    // now we should be able to open the database
    if (reader.hasError()) {
        QFAIL(qPrintable(reader.errorString()));
    }

    // try the same again, but this time with one wrong key component each time
    auto compositeKeyDec2 = QSharedPointer<CompositeKey>::create();
    compositeKeyDec2->addKey(QSharedPointer<PasswordKey>::create("wrong password"));
    compositeKeyDec2->addKey(fileKeyEnc);
    compositeKeyDec2->addChallengeResponseKey(challengeResponseKeyEnc);
    buffer.seek(0);
    QVERIFY(!reader.readDatabase(&buffer, compositeKeyDec2, db2.data()));
    QVERIFY(reader.hasError());

    auto compositeKeyDec3 = QSharedPointer<CompositeKey>::create();
    compositeKeyDec3->addKey(passwordKeyEnc);
    auto fileKeyWrong = QSharedPointer<FileKey>::create();
    fileKeyWrong->load(QString("%1/%2").arg(QString(KEEPASSX_TEST_DATA_DIR), "FileKeyHashed2.key"), &error);
    if (!error.isEmpty()) {
        QFAIL(qPrintable(error));
    }
    compositeKeyDec3->addKey(fileKeyWrong);
    compositeKeyDec3->addChallengeResponseKey(challengeResponseKeyEnc);
    buffer.seek(0);
    QVERIFY(!reader.readDatabase(&buffer, compositeKeyDec3, db2.data()));
    QVERIFY(reader.hasError());

    auto compositeKeyDec4 = QSharedPointer<CompositeKey>::create();
    compositeKeyDec4->addKey(passwordKeyEnc);
    compositeKeyDec4->addKey(fileKeyEnc);
    compositeKeyDec4->addChallengeResponseKey(QSharedPointer<MockChallengeResponseKey>::create(QByteArray(16, 0x20)));
    buffer.seek(0);
    QVERIFY(!reader.readDatabase(&buffer, compositeKeyDec4, db2.data()));
    QVERIFY(reader.hasError());
}

void TestKeys::testAesKdfSeedSize()
{
    QFETCH(int, seedSize);
    QFETCH(bool, valid);

    // The seed is the AES-256 key
    auto kdf = KeePass2::uuidToKdf(KeePass2::KDF_AES_KDBX4);
    QCOMPARE(kdf->setSeed(QByteArray(seedSize, '\x4B')), valid);

    // Also when it is read from the KDF parameters of a database
    auto params = kdf->writeParameters();
    params.insert(KeePass2::KDFPARAM_AES_SEED, QByteArray(seedSize, '\x4B'));
    QCOMPARE(!KeePass2::kdfFromParameters(params).isNull(), valid);

    // If an invalid seed is set anyway, the transformation fails instead of skipping the AES rounds
    AesKdf aesKdf;
    aesKdf.setRounds(1);
    // The qualified call bypasses the size check of AesKdf::setSeed()
    if (aesKdf.Kdf::setSeed(QByteArray(seedSize, '\x4B'))) {
        if (!valid) {
            QTest::ignoreMessage(QtWarningMsg, QRegularExpression("^SymmetricCipher::aesKdf: "));
        }
        QByteArray result;
        QCOMPARE(aesKdf.transform(QByteArray(32, '\x7E'), result), valid);
        QCOMPARE(result.isEmpty(), !valid);
    }
}

void TestKeys::testAesKdfSeedSize_data()
{
    QTest::addColumn<int>("seedSize");
    QTest::addColumn<bool>("valid");

    QTest::newRow("8 bytes") << 8 << false;
    QTest::newRow("16 bytes") << 16 << false;
    QTest::newRow("31 bytes") << 31 << false;
    QTest::newRow("32 bytes") << 32 << true;
    QTest::newRow("33 bytes") << 33 << false;
}

void TestKeys::testFido2KeyData()
{
    const QByteArray keyPart(Fido2KeyData::KeyPartSize, 'k');
    const QByteArray hmacSecret1(Fido2KeyData::KeyPartSize, '1');
    const QByteArray hmacSecret2(Fido2KeyData::KeyPartSize, '2');

    auto data = Fido2KeyData::create();
    QCOMPARE(data.challenge().size(), Fido2KeyData::ChallengeSize);
    QVERIFY(data.challenge() != Fido2KeyData::create().challenge());
    QVERIFY(!data.isValid());

    QVERIFY(!data.addCredential("Short", "id", "short", keyPart));
    QVERIFY(data.addCredential("Key 1", "id1", hmacSecret1, keyPart));
    QVERIFY(data.addCredential("Key 2", "id2", hmacSecret2, keyPart));
    QVERIFY(data.isValid());

    QVariantMap customData;
    QVERIFY(!Fido2KeyData::isPresent(customData));
    data.store(customData);
    QVERIFY(Fido2KeyData::isPresent(customData));

    QString error;
    auto loaded = Fido2KeyData::load(customData, &error);
    QVERIFY2(loaded.isValid(), qPrintable(error));
    QCOMPARE(loaded.toJson(), data.toJson());
    QCOMPARE(loaded.credentials().first().name, QString("Key 1"));
    QCOMPARE(loaded.unwrapKeyPart("id1", hmacSecret1), keyPart);
    QCOMPARE(loaded.unwrapKeyPart("id2", hmacSecret2), keyPart);
    QVERIFY(loaded.unwrapKeyPart("id1", hmacSecret2) != keyPart);
    QVERIFY(loaded.unwrapKeyPart("id3", hmacSecret1).isEmpty());
    QVERIFY(loaded.unwrapKeyPart("id1", {}).isEmpty());

    QVERIFY(loaded.removeCredential("id1"));
    QVERIFY(!loaded.removeCredential("id1"));
    QVERIFY(loaded.unwrapKeyPart("id1", hmacSecret1).isEmpty());
    QCOMPARE(loaded.unwrapKeyPart("id2", hmacSecret2), keyPart);

    Fido2KeyData::remove(customData);
    QVERIFY(!Fido2KeyData::isPresent(customData));
}

void TestKeys::testFido2KeyDataFormat()
{
    // The first block is AES-256 of an all-zero block using an all-zero key, ignored members are optional
    const QByteArray json = R"({
        "CompatVersion": "1",
        "Group": [{
            "ValidationType": "HMAC-SHA512",
            "ValidationIn": "aWdub3JlZA==",
            "ValidationOut": "aWdub3JlZA==",
            "Challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "Factor": [{
                "Name": "Key",
                "TypeUUID": "15F77F9D-A65C-4A2E-B2B5-171F7B2DF41A",
                "KeyType": "AES-CBC",
                "KeySalt": "AAAAAAAAAAAAAAAAAAAAAA==",
                "WrappedKey": "%1",
                "CredentialID": "aWQ="
            }]
        }]
    })";
    const auto firstBlock = QByteArray::fromHex("dc95c078a2408989ad48a21492842087");
    const auto wrappedKey = firstBlock + QByteArray(16, '\0');

    QString error;
    const auto data = Fido2KeyData::fromJson(QByteArray(json).replace("%1", wrappedKey.toBase64()), &error);
    QVERIFY2(data.isValid(), qPrintable(error));
    QCOMPARE(data.credentialIds(), QList<QByteArray>{"id"});
    const auto keyPart = data.unwrapKeyPart("id", QByteArray(32, '\0'));
    QCOMPARE(keyPart.size(), 32);
    QCOMPARE(keyPart.left(16), QByteArray(16, '\0'));
}

void TestKeys::testFido2KeyDataInvalid()
{
    QFETCH(QByteArray, json);

    QString error;
    QVERIFY(!Fido2KeyData::fromJson(json, &error).isValid());
    QVERIFY(!error.isEmpty());
}

void TestKeys::testFido2KeyDataInvalid_data()
{
    QTest::addColumn<QByteArray>("json");

    auto data = Fido2KeyData::create();
    QTest::newRow("No credentials") << data.toJson();
    QVERIFY(data.addCredential("Key", "id", QByteArray(32, '1'), QByteArray(32, 'k')));
    const auto valid = data.toJson();
    QVERIFY(Fido2KeyData::fromJson(valid).isValid());

    QTest::newRow("Empty") << QByteArray();
    QTest::newRow("Not JSON") << QByteArray("<FactorInfo/>");
    QTest::newRow("Truncated") << valid.chopped(1);
    QTest::newRow("Unsupported version") << QByteArray(valid).replace(R"("CompatVersion":"1")",
                                                                      R"("CompatVersion":"2")");
    QTest::newRow("Comprehensive") << QByteArray(valid).replace(R"({"CompatVersion")",
                                                                R"({"Comprehensive":true,"CompatVersion")");
    QTest::newRow("Multiple groups") << QByteArray(valid).replace(R"("Group":[)", R"("Group":[{},)");
    QTest::newRow("Missing challenge") << QByteArray(valid).replace("Challenge", "Unknown");
    QTest::newRow("Unsupported factor") << QByteArray(valid).replace("15f77f9d-a65c-4a2e-b2b5-171f7b2df41a",
                                                                     "c127a67f-be51-4bba-ac6f-7351e8a70ba0");
    QTest::newRow("Unsupported key type") << QByteArray(valid).replace("AES-CBC", "Unknown");
    QTest::newRow("Invalid credential id") << QByteArray(valid).replace(R"("CredentialID":")", R"("CredentialID":"!)");
    QTest::newRow("Invalid key salt") << QByteArray(valid).replace(R"("KeySalt":")", R"("KeySalt":"AAAA)");
    QTest::newRow("Invalid wrapped key") << QByteArray(valid).replace(R"("WrappedKey":")", R"("WrappedKey":"AAAA)");
}

void TestKeys::testFido2Database()
{
    MockFido2 fido2("1234");

    // Registration reports errors and refuses to add the same device twice
    auto fido2Key = Fido2Key::create();
    QString error;
    QVERIFY(!fido2Key->registerSecurityKey("Key 1", "1234", &error));
    QVERIFY(!error.isEmpty());
    fido2.connectDevice("device1");
    QVERIFY(!fido2Key->registerSecurityKey("Key 1", "wrong", &error));
    QVERIFY(fido2Key->registerSecurityKey("Key 1", "1234", &error));
    QVERIFY(!fido2Key->registerSecurityKey("Key 1", "1234", &error));
    fido2.connectDevice("device2");
    QVERIFY(fido2Key->registerSecurityKey("Key 2", "1234", &error));
    QCOMPARE(fido2Key->data().credentials().size(), 2);

    auto passwordKey = QSharedPointer<PasswordKey>::create("password");
    auto compositeKey = QSharedPointer<CompositeKey>::create();
    compositeKey->addKey(passwordKey);
    compositeKey->addChallengeResponseKey(fido2Key);

    // Saving does not require a security key
    fido2.disconnectDevice();
    auto db = QSharedPointer<Database>::create();
    auto kdf = KeePass2::uuidToKdf(KeePass2::KDF_AES_KDBX4);
    kdf->setRounds(1);
    db->setKdf(kdf);
    QVERIFY(db->setKey(compositeKey));
    fido2Key->data().store(db->publicCustomData());
    QBuffer buffer;
    QVERIFY(buffer.open(QBuffer::ReadWrite));
    KeePass2Writer writer;
    QVERIFY2(writer.writeDatabase(&buffer, db.data()), qPrintable(writer.errorString()));
    QCOMPARE(fido2.hmacRequests(), 0);

    auto open = [&](const QByteArray& device, const QString& pin, const QString& password, QString& openError) {
        fido2.connectDevice(device);
        // Only the public header is available before unlocking
        KeePass2Reader reader;
        buffer.seek(0);
        auto header = QSharedPointer<Database>::create();
        if (!reader.readDatabase(&buffer, {}, header.data())) {
            openError = reader.errorString();
            return QSharedPointer<Database>();
        }

        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(password));
        key->addChallengeResponseKey(
            QSharedPointer<Fido2Key>::create(Fido2KeyData::load(header->publicCustomData()), pin));
        buffer.seek(0);
        auto opened = QSharedPointer<Database>::create();
        if (!reader.readDatabase(&buffer, key, opened.data())) {
            openError = reader.errorString();
            return QSharedPointer<Database>();
        }
        return opened;
    };

    // Any registered device unlocks the database
    error.clear();
    QVERIFY2(open("device1", "1234", "password", error), qPrintable(error));
    auto opened = open("device2", "1234", "password", error);
    QVERIFY2(opened, qPrintable(error));

    // Everything else does not
    QVERIFY(!open("device3", "1234", "password", error));
    QVERIFY(error.contains(Fido2::resultMessage(Fido2::Result::NoCredential)));
    QVERIFY(!open("device1", "4321", "password", error));
    QVERIFY(error.contains(Fido2::resultMessage(Fido2::Result::PinInvalid)));
    QVERIFY(!open("", "1234", "password", error));
    QVERIFY(error.contains(Fido2::resultMessage(Fido2::Result::NoDevice)));
    QVERIFY(!open("device1", "1234", "wrong", error));

    // The password alone is not sufficient
    buffer.seek(0);
    auto passwordOnly = QSharedPointer<CompositeKey>::create();
    passwordOnly->addKey(passwordKey);
    KeePass2Reader reader;
    QVERIFY(!reader.readDatabase(&buffer, passwordOnly, QSharedPointer<Database>::create().data()));

    // An opened database can be saved without the device and keeps its public information
    fido2.disconnectDevice();
    const auto requests = fido2.hmacRequests();
    buffer.close();
    buffer.setData({});
    QVERIFY(buffer.open(QBuffer::ReadWrite));
    QVERIFY2(writer.writeDatabase(&buffer, opened.data()), qPrintable(writer.errorString()));
    QCOMPARE(fido2.hmacRequests(), requests);
    QVERIFY2(open("device1", "1234", "password", error), qPrintable(error));
}

void TestKeys::testFido2Serialization()
{
    MockFido2 fido2({});
    fido2.connectDevice("device");
    auto fido2Key = Fido2Key::create();
    QVERIFY(fido2Key->registerSecurityKey("Key", {}));
    QVERIFY(fido2Key->challenge("challenge"));
    QCOMPARE(fido2Key->rawKey().size(), 32);

    auto compositeKey = QSharedPointer<CompositeKey>::create();
    compositeKey->addChallengeResponseKey(fido2Key);

    // The device is still required after restoring the key
    CompositeKey restored;
    restored.setRawKey(compositeKey->serialize());
    auto restoredKey = restored.getChallengeResponseKey(Fido2Key::UUID).staticCast<Fido2Key>();
    QVERIFY(restoredKey);
    QVERIFY(!restoredKey->isUnlocked());
    fido2.disconnectDevice();
    QVERIFY(!restoredKey->challenge("challenge"));
    QVERIFY(!restoredKey->error().isEmpty());
    fido2.connectDevice("device");
    QVERIFY(restoredKey->challenge("challenge"));
    QCOMPARE(restoredKey->rawKey(), fido2Key->rawKey());

    // The key part is appended to the other components of the composite key
    const auto passwordKey = QSharedPointer<PasswordKey>::create("password");
    compositeKey->addKey(passwordKey);
    AesKdf kdf(false);
    kdf.setRounds(1);
    kdf.randomizeSeed();
    QByteArray transformed;
    QVERIFY(compositeKey->transform(kdf, transformed));
    QByteArray expected;
    QVERIFY(kdf.transform(CryptoHash::hash(passwordKey->rawKey() + fido2Key->rawKey(), CryptoHash::Sha256), expected));
    QCOMPARE(transformed, expected);
}
