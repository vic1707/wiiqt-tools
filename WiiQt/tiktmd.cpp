// SPDX-License-Identifier: GPL-3.0-only
#include "tiktmd.h"
#include "tools.h"
#include "aes.h"

#include <iostream>

bool CheckTmdMetadata( const QByteArray &tmd )
{
    if( tmd.size() < 0x1e4 || qFromBigEndian<quint32>( (const uchar*)tmd.constData() ) != ES_SIG_RSA2048
        || !tmd.mid( 0x140, 0x40 ).contains( '\0' ) )
        return false;

    quint16 count = qFromBigEndian<quint16>( (const uchar*)tmd.constData() + 0x1de );
    return count && tmd.size() >= 0x1e4 + count * 0x24;
}

bool CheckTicketMetadata( const QByteArray &ticket )
{
    return ticket.size() >= 0x2a4 && qFromBigEndian<quint32>( (const uchar*)ticket.constData() ) == ES_SIG_RSA2048
            && ticket.mid( 0x140, 0x40 ).contains( '\0' );
}

bool CheckTitleMetadata( const QByteArray &tmd, const QByteArray &ticket )
{
    return CheckTmdMetadata( tmd ) && CheckTicketMetadata( ticket );
}

bool DecryptAndVerifyTitle( NusJob &job )
{
    if( !job.tid || job.data.size() < 3 || !CheckTitleMetadata( job.data.at( 0 ), job.data.at( 1 ) ) )
        return false;

    Tmd tmd( job.data.at( 0 ) );
    Ticket ticket( job.data.at( 1 ), false );
    quint16 count = tmd.Count();
    if( job.data.size() != count + 2 || tmd.Tid() != job.tid || ticket.Tid() != job.tid || tmd.Version() != job.version )
        return false;

    QSet<quint16> indices;
    QSet<QString> cids;
    quint64 totalSize = 0;
    for( quint16 i = 0; i < count; i++ )
    {
        quint64 size = tmd.Size( i );
        totalSize += size;
        //a nand cant hold more than 0x20000000 bytes of files
        if( size > 0x20000000 || totalSize > 0x20000000 || indices.contains( tmd.Index( i ) )
            || cids.contains( tmd.Cid( i ) ) || ( tmd.Type( i ) != 1 && tmd.Type( i ) != 0x8001 ) )
            return false;

        indices.insert( tmd.Index( i ) );
        cids.insert( tmd.Cid( i ) );
        QByteArray &content = job.data[ i + 2 ];
        if( !job.decrypt )
        {
            if( content.size() % 16 || (quint64)content.size() < ( ( size + 15 ) & ~quint64( 15 ) ) )
                return false;
            //set the key every time, creating a Ticket changes the key the aes code is using
            AesSetKey( ticket.DecryptedKey() );
            content = AesDecrypt( tmd.Index( i ), content );
        }
        if( (quint64)content.size() < size )
            return false;
        content.resize( size );
        if( GetSha1( content ) != tmd.Hash( i ) )
            return false;
    }
    job.decrypt = true;
    return true;
}

Tmd::Tmd( const QByteArray &stuff )
{
    data = stuff;
    p_tmd = NULL;
    if( data.isEmpty() || data.size() < 4 )//maybe 4 is still too low?
        return;

    SetPointer();
    if( (quint32)data.size() != SignedSize() )
    {
        data.resize( SignedSize() );
        SetPointer();
	}
    //hexdump( stuff );
}

quint64 Tmd::Tid()
{
    if( !p_tmd )
        return 0;
    return qFromBigEndian( p_tmd->title_id );
}

bool Tmd::SetTid( quint64 tid )
{
    if( !p_tmd )
        return false;

    p_tmd->title_id = qFromBigEndian( tid );
    return true;
}

quint64 Tmd::IOS()
{
    if( !p_tmd )
        return 0;
    return qFromBigEndian( p_tmd->sys_version );
}

bool Tmd::SetIOS( quint64 ios )
{
    if( !p_tmd )
        return false;

    p_tmd->sys_version = qFromBigEndian( ios );
    return true;
}

bool Tmd::SetAhb( bool remove )
{
    if( !p_tmd )
        return false;

	quint32 access = qFromBigEndian( p_tmd->access_rights );
	if( remove )
		access |=  1;
	else
		access &= 0xfffffffe;
	p_tmd->access_rights = qToBigEndian( access );
    return true;
}

bool Tmd::SetDiskAccess( bool allow )
{
    if( !p_tmd )
        return false;

	quint32 access = qFromBigEndian( p_tmd->access_rights );
	if( allow )
		access |=  2;
	else
		access &= 0xfffffffd;
	p_tmd->access_rights = qToBigEndian( access );
    return true;
}

quint32 Tmd::AccessFlags()
{
	if( !p_tmd )
		return 0;

	return qFromBigEndian( p_tmd->access_rights );
}

quint16 Tmd::Gid()
{
    if( !p_tmd )
        return 0;
    return qFromBigEndian( p_tmd->group_id );
}

QString Tmd::Cid( quint16 i )
{
    if( !p_tmd || i > qFromBigEndian( p_tmd->num_contents ) )
        return QString();
    return QString( "%1" ).arg( qFromBigEndian( p_tmd->contents[ i ].cid ), 8, 16, QChar( '0' ) );
}

QByteArray Tmd::Hash( quint16 i )
{
    if( !p_tmd || i > qFromBigEndian( p_tmd->num_contents ) )
        return QByteArray();

    return QByteArray( (const char*)&p_tmd->contents[ i ].hash, 20 );
}

bool Tmd::SetHash( quint16 cid, const QByteArray &hash )
{
    if( !p_tmd || cid >= qFromBigEndian( p_tmd->num_contents ) || hash.size() != 20 )
        return false;

    const char* h = hash.data();
    for( quint8 i = 0; i < 20; i++ )
        p_tmd->contents[ cid ].hash[ i ] = h[ i ];
    return true;
}

quint16 Tmd::Count()
{
    if( !p_tmd )
        return 0;

    return qFromBigEndian( p_tmd->num_contents );
}

quint16 Tmd::Version()
{
    if( !p_tmd )
        return 0;

    return qFromBigEndian( p_tmd->title_version );
}

bool Tmd::SetVersion( quint16 v )
{
    if( !p_tmd )
        return false;

    p_tmd->title_version = qFromBigEndian( v );
    return true;
}

quint64 Tmd::Size( quint16 i )
{
    if( !p_tmd || i >= qFromBigEndian( p_tmd->num_contents ) )
        return 0;
    return qFromBigEndian( p_tmd->contents[ i ].size );
}

bool Tmd::SetSize( quint16 cid, quint32 size )
{
    if( !p_tmd || cid >= qFromBigEndian( p_tmd->num_contents ) )
        return false;

    p_tmd->contents[ cid ].size = qFromBigEndian( (quint64)size );
    return true;
}

quint16 Tmd::Index( quint16 i )
{
	if( !p_tmd || i > qFromBigEndian( p_tmd->num_contents ) )
		return 0;
	return qFromBigEndian( p_tmd->contents[ i ].index );
}

quint16 Tmd::BootIndex()
{
	if( !p_tmd )
		return 0;
	return qFromBigEndian( p_tmd->boot_index );
}

quint16 Tmd::Type( quint16 i )
{
    if( !p_tmd || i > qFromBigEndian( p_tmd->num_contents ) )
        return 0;
    return qFromBigEndian( p_tmd->contents[ i ].type );
}

bool Tmd::SetType( quint16 cid, quint16 type )
{
    if( !p_tmd || cid >= qFromBigEndian( p_tmd->num_contents ) )
        return false;

    p_tmd->contents[ cid ].type = qFromBigEndian( type );
    return true;
}

quint32 Tmd::SignedSize()
{
    if( !p_tmd )
        return 0;
    return payLoadOffset + sizeof( tmd ) + ( sizeof( tmd_content ) * qFromBigEndian( p_tmd->num_contents ) );
}

void Tmd::SetPointer()
{
    payLoadOffset = 0;
    if( data.startsWith( "\x0\x1\x0\x0" ) )
        payLoadOffset = sizeof( sig_rsa2048 );

    else if( data.startsWith( "\x0\x1\x0\x1" ) )
        payLoadOffset = sizeof( sig_rsa4096 );

    else if( data.startsWith( "\x0\x1\x0\x2" ) )
        payLoadOffset = sizeof( sig_ecdsa );

    p_tmd = (tmd*)((quint8*)data.data() + payLoadOffset);
}

void Tmd::Dbg()
{
    if( !p_tmd )
        return;

    QString contents;
    quint16 cnt = Count();
    for( quint16 i = 0; i < cnt; i++ )
    {
        contents += QString( "%1 %2 %3 %4 " ).arg( i, 2, 16 ).arg( Type( i ), 4, 16 ).arg( Cid( i ) ).arg( Size( i ), 8, 16 )
                    + Hash( i ).toHex() + "\n";
    }

    QString s = QString( "TMD Dbg:\ntid:: %1\ncnt:: %2\n" )
                .arg( Tid(), 16, 16, QChar( '0' ) )
                .arg( cnt ) + contents;
	qDebug() << s;
	quint8 *p = (quint8*)data.data();
	qDebug() << "data" << p;
	qDebug() << "pointer" << p_tmd;
	qDebug() << "po" << payLoadOffset << SignedSize();
}

bool Tmd::FakeSign()
{
    if( !p_tmd || payLoadOffset < 5 )
        return false;

    quint32 size = SignedSize();
    memset( (void*)( data.data() + 4 ), 0, payLoadOffset - 4 );//zero the RSA

    quint16 i = 0;
    bool ret = false;//brute force the sha1
	quint16 *fs = (quint16*)&p_tmd->reserved2;
    do
	{
		*fs = i;//no need to worry about endian here
		if( GetSha1( data.mid( payLoadOffset, size ) ).startsWith( '\0' ) )
        {
            ret = true;
            break;
        }
    }
	while( ++i );
    return ret;
}

Ticket::Ticket( const QByteArray &stuff, bool fixKeyIndex )
{
    data = stuff;
    p_tik = NULL;
    if( data.isEmpty() || data.size() < 4 )//maybe 4 is still too low?
        return;

    SetPointer();

    quint8 iv[ 16 ];
    quint8 keyin[ 16 ];
    quint8 keyout[ 16 ];
    quint8 commonkey[ 16 ] = COMMON_KEY;

    quint8 *enc_key = (quint8 *)&p_tik->cipher_title_key;
    memcpy( keyin, enc_key, sizeof keyin );
    memset( keyout, 0, sizeof keyout );
    memset( iv, 0, sizeof iv);
    memcpy( iv, &p_tik->titleid, sizeof p_tik->titleid );

    aes_set_key( commonkey );
    aes_decrypt( iv, keyin, keyout, sizeof( keyin ) );

    decKey = QByteArray( (const char*)&keyout, 16 );

    if( (quint32)data.size() != SignedSize() )
    {
        data.resize( SignedSize() );
        SetPointer();
    }
	quint8 *keyindex = ((quint8*)p_tik) + 0xb1;
	if( fixKeyIndex && ( *keyindex > 0 ) )
	{
		if( *keyindex == 1 )//for now, just bail out for korean key
		{
			qWarning() << "Ticket::Ticket -> ticket uses the korean key. Only titles encrypted with the common key are supported";
			return;
		}
		qWarning() << "Ticket::Ticket -> key index is" << Qt::hex << *keyindex << ". Setting it to 0 and fakesigning";

		*keyindex = 0;//anything other than 0 or 1 is probably an error.  fix it
		FakeSign();
		//hexdump( data );
	}
}

quint64 Ticket::Tid()
{
    if( !p_tik )
        return 0;
    return qFromBigEndian( p_tik->titleid );
}

bool Ticket::SetTid( quint64 tid )
{
    if( !p_tik )
        return false;

	p_tik->titleid = qFromBigEndian( tid );

	//create new title key
	quint8 iv[ 16 ];
	quint8 keyin[ 16 ];
	quint8 commonkey[ 16 ] = COMMON_KEY;

	memcpy( &keyin, (quint8 *)decKey.data(), 16 );
	memset( &p_tik->cipher_title_key, 0, 16 );
	memset( &iv, 0, 16 );
	memcpy( &iv, &p_tik->titleid, sizeof(quint64) );

	aes_set_key( (quint8 *)&commonkey );
	aes_encrypt( (quint8 *)&iv, (quint8 *)&keyin,
                 (quint8 *)&p_tik->cipher_title_key, 16 );

    return true;
}

QByteArray Ticket::DecryptedKey()
{
    return decKey;
}

quint32 Ticket::SignedSize()
{
    return payLoadOffset + sizeof( tik );
}

void Ticket::SetPointer()
{
    payLoadOffset = 0;
    if( data.startsWith( "\x0\x1\x0\x0" ) )
        payLoadOffset = sizeof( sig_rsa2048 );

    else if( data.startsWith( "\x0\x1\x0\x1" ) )
        payLoadOffset = sizeof( sig_rsa4096 );

    else if( data.startsWith( "\x0\x1\x0\x2" ) )
        payLoadOffset = sizeof( sig_ecdsa );

    p_tik = (tik*)((quint8*)(data.data()) + payLoadOffset);
}

bool Ticket::FakeSign()
{
    if( !p_tik || payLoadOffset < 5 )
        return false;

    quint32 size = SignedSize();
    memset( (void*)( data.data() + 4 ), 0, payLoadOffset - 4 );//zero the RSA

    quint16 i = 0;
    bool ret = false;//brute force the sha1
    do
    {
        p_tik->padding = i;//no need to worry about endian here
        if( GetSha1( data.mid( payLoadOffset, size ) ).startsWith( '\0' ) )
        {
            ret = true;
            break;
        }
    }
    while( ++i );
    return ret;
}


// Signature checks for tickets, TMDs and certificates.
//
// A signed blob starts with a big-endian signature type, the signature and
// padding to a multiple of 0x40 bytes. The signed body follows, starting with
// the 0x40-byte issuer chain, such as "Root-CA00000001-XS00000003": the key
// named XS00000003 in the certificate issued by Root-CA00000001. A certificate
// body continues with the key type at 0x40, the key's name at 0x44 and the
// public key at 0x88; an RSA key is the modulus then a 4-byte exponent.
// Signatures are RSA with PKCS #1 v1.5 padding over the body's SHA-1.
namespace
{

const quint32 SIG_RSA4096 = 0x10000;
const quint32 SIG_RSA2048 = 0x10001;
const quint32 SIG_ECC = 0x10002;
const quint32 KEY_RSA4096 = 0;
const quint32 KEY_RSA2048 = 1;
const quint32 KEY_ECC = 2;

// bytes taken by the signature type, the signature and its padding; 0 if unknown
int SignatureBlockSize( quint32 type )
{
    switch( type )
    {
    case SIG_RSA4096: return 4 + 0x200 + 0x3c;
    case SIG_RSA2048: return 4 + 0x100 + 0x3c;
    case SIG_ECC:     return 4 + 0x3c + 0x40;
    }
    return 0;
}

// bytes taken by a certificate body; 0 if the key type is unknown
int CertificateBodySize( quint32 keyType )
{
    switch( keyType )
    {
    case KEY_RSA4096: return 0x88 + 0x200 + 4 + 0x34;
    case KEY_RSA2048: return 0x88 + 0x100 + 4 + 0x34;
    case KEY_ECC:     return 0x88 + 0x3c + 0x3c;
    }
    return 0;
}

// the NUL-terminated string in the size bytes at text
QByteArray FixedString( const char *text, int size )
{
    return QByteArray( text, qstrnlen( text, size ) );
}

// Unsigned integers as little-endian arrays of 32-bit words.
typedef QVector<quint32> Number;

Number FromBigEndian( const quint8 *bytes, int size )
{
    Number number( size / 4 );
    for( int i = 0; i < number.size(); i++ )
        number[ i ] = qFromBigEndian<quint32>( bytes + size - 4 * ( i + 1 ) );
    return number;
}

QByteArray ToBigEndian( const Number &number )
{
    QByteArray bytes( number.size() * 4, '\0' );
    for( int i = 0; i < number.size(); i++ )
        qToBigEndian<quint32>( number[ i ], reinterpret_cast<uchar *>( bytes.data() + bytes.size() - 4 * ( i + 1 ) ) );
    return bytes;
}

bool AtLeast( const Number &a, const Number &b )
{
    for( int i = a.size() - 1; i >= 0; i-- )
        if( a[ i ] != b[ i ] )
            return a[ i ] > b[ i ];
    return true;
}

// a -= b, ignoring the borrow out of the top word
void Subtract( Number &a, const Number &b )
{
    quint64 borrow = 0;
    for( int i = 0; i < a.size(); i++ )
    {
        const quint64 difference = quint64( a[ i ] ) - b[ i ] - borrow;
        a[ i ] = quint32( difference );
        borrow = ( difference >> 32 ) & 1;
    }
}

// Montgomery arithmetic modulo an odd modulus M of n words, with R = 2^(32n)
// (Koc, Acar and Kaliski's CIOS method).
class Montgomery
{
public:
    explicit Montgomery( const Number &modulus ) : m( modulus )
    {
        // -1/M mod 2^32 by Newton's iteration; an odd x is its own inverse mod 8
        quint32 inverse = m[ 0 ];
        for( int i = 0; i < 4; i++ )
            inverse *= 2 - m[ 0 ] * inverse;
        mPrime = 0 - inverse;

        // R^2 mod M, doubling 1 modulo M 64n times
        rSquared = Number( m.size() );
        rSquared[ 0 ] = 1;
        for( int i = 0; i < 64 * m.size(); i++ )
        {
            const bool carry = rSquared.last() >> 31;
            for( int j = m.size() - 1; j > 0; j-- )
                rSquared[ j ] = ( rSquared[ j ] << 1 ) | ( rSquared[ j - 1 ] >> 31 );
            rSquared[ 0 ] <<= 1;
            if( carry || AtLeast( rSquared, m ) )
                Subtract( rSquared, m );
        }
    }

    // a * b / R mod M, for a, b < M
    Number Multiply( const Number &a, const Number &b ) const
    {
        const int n = m.size();
        QVector<quint32> t( n + 2 );
        for( int i = 0; i < n; i++ )
        {
            quint64 carry = 0;
            for( int j = 0; j < n; j++ )
            {
                const quint64 sum = t[ j ] + quint64( a[ j ] ) * b[ i ] + carry;
                t[ j ] = quint32( sum );
                carry = sum >> 32;
            }
            quint64 sum = t[ n ] + carry;
            t[ n ] = quint32( sum );
            t[ n + 1 ] = quint32( sum >> 32 );

            const quint32 factor = t[ 0 ] * mPrime;
            carry = ( t[ 0 ] + quint64( factor ) * m[ 0 ] ) >> 32;
            for( int j = 1; j < n; j++ )
            {
                sum = t[ j ] + quint64( factor ) * m[ j ] + carry;
                t[ j - 1 ] = quint32( sum );
                carry = sum >> 32;
            }
            sum = t[ n ] + carry;
            t[ n - 1 ] = quint32( sum );
            t[ n ] = t[ n + 1 ] + quint32( sum >> 32 );
        }
        Number result = t.mid( 0, n );
        if( t[ n ] || AtLeast( result, m ) )
            Subtract( result, m );
        return result;
    }

    // base ^ exponent mod M
    Number Power( Number base, quint32 exponent ) const
    {
        while( AtLeast( base, m ) )
            Subtract( base, m );
        Number one( m.size() );
        one[ 0 ] = 1;
        const Number scaledBase = Multiply( base, rSquared );
        Number result = Multiply( one, rSquared );
        for( int bit = 31; bit >= 0; bit-- )
        {
            result = Multiply( result, result );
            if( exponent & ( 1u << bit ) )
                result = Multiply( result, scaledBase );
        }
        return Multiply( result, one );
    }

private:
    Number m;
    quint32 mPrime;
    Number rSquared;
};

// Checks an RSA signature of size bytes over a body whose SHA-1 is digest,
// against the modulus (followed by the exponent) at key.
int CheckRsa( const QByteArray &digest, const quint8 *signature, const quint8 *key, int size )
{
    const Number modulus = FromBigEndian( key, size );
    if( !( modulus[ 0 ] & 1 ) )
        return ERROR_RSA_HASH;
    const QByteArray decrypted = ToBigEndian( Montgomery( modulus ).Power( FromBigEndian( signature, size ),
                                                                         qFromBigEndian<quint32>( key + size ) ) );

    // PKCS #1 v1.5: 00 01, 0xff padding, 00, then SHA-1's DigestInfo
    static const char sha1DigestInfo[] = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02,
                                           0x1a, 0x05, 0x00, 0x04, 0x14 };
    QByteArray expected( size, char( 0xff ) );
    expected[ 0 ] = 0;
    expected[ 1 ] = 1;
    expected[ size - 20 - int( sizeof sha1DigestInfo ) - 1 ] = 0;
    expected.replace( size - 20 - int( sizeof sha1DigestInfo ), int( sizeof sha1DigestInfo ),
                      QByteArray( sha1DigestInfo, sizeof sha1DigestInfo ) );
    expected.replace( size - 20, 20, digest );
    if( decrypted == expected )
        return ERROR_SUCCESS;

    // Old IOS versions compared only the hashes, as C strings: a decrypted hash
    // that matches up to its first NUL byte passed (the "trucha" bug)
    const QByteArray decryptedDigest = decrypted.right( 20 );
    bool truncatedMatch = true;
    for( int i = 0; i < 20 && truncatedMatch; i++ )
    {
        truncatedMatch = decryptedDigest[ i ] == digest[ i ];
        if( !decryptedDigest[ i ] )
            break;
    }
    if( truncatedMatch )
        return ERROR_RSA_FAKESIGNED;

    qDebug() << "Decrypted signature hash:" << qPrintable( QString( decryptedDigest.toHex() ) );
    qDebug() << "               SHA1 hash:" << qPrintable( QString( digest.toHex() ) );
    return ERROR_RSA_HASH;
}

}

int check_cert_chain( const QByteArray &data )
{
    if( data.size() < 4 )
        return ERROR_SIG_TYPE;
    quint32 signatureType = qFromBigEndian<quint32>( data.constData() );
    const int signatureSize = SignatureBlockSize( signatureType );
    if( !signatureSize )
        return ERROR_SIG_TYPE;
    if( data.size() <= signatureSize )
        return ERROR_SUB_TYPE;

    // the signature and body being checked: first the blob's, then those of
    // each certificate up the chain
    const quint8 *signature = reinterpret_cast<const quint8 *>( data.constData() ) + 4;
    QByteArray body = data.mid( signatureSize );
    const QByteArray certificates = QByteArray::fromRawData( reinterpret_cast<const char *>( certs_dat ), CERTS_DAT_SIZE );

    // each step goes to a shorter issuer chain
    for( ;; )
    {
        const QByteArray issuer = FixedString( body.constData(), qMin( body.size(), 0x40 ) );
        if( issuer == "Root" )
        {
            if( signatureType != SIG_RSA4096 )
                return ERROR_SIG_TYPE;
            return CheckRsa( GetSha1( body ), signature, root_dat, 0x200 );
        }

        // the certificate issued by the chain's parent ("Root-CA00000001") to
        // its last name ("XS00000003"); a chain without parent has an empty one
        const int dash = issuer.lastIndexOf( '-' );
        const QByteArray parent = dash < 0 ? QByteArray() : issuer.left( dash );
        const QByteArray name = issuer.mid( dash + 1 );
        const char *certificate = nullptr;
        int certificateSignatureSize = 0;
        quint32 keyType = 0;
        for( int offset = 0; offset < certificates.size() && !certificate; )
        {
            const char *candidate = certificates.constData() + offset;
            const int candidateSignatureSize = SignatureBlockSize( qFromBigEndian<quint32>( candidate ) );
            if( !candidateSignatureSize )
                return ERROR_SIG_TYPE;
            const char *candidateBody = candidate + candidateSignatureSize;
            const quint32 candidateKeyType = qFromBigEndian<quint32>( candidateBody + 0x40 );
            const int candidateBodySize = CertificateBodySize( candidateKeyType );
            if( !candidateBodySize )
                return ERROR_SUB_TYPE;
            if( FixedString( candidateBody, 0x40 ) == parent && FixedString( candidateBody + 0x44, 0x40 ) == name )
            {
                certificate = candidate;
                certificateSignatureSize = candidateSignatureSize;
                keyType = candidateKeyType;
            }
            offset += candidateSignatureSize + candidateBodySize;
        }
        if( !certificate )
            return ERROR_CERT_NOT_FOUND;

        // certificates below Root carry RSA-2048 keys
        if( signatureType - SIG_RSA4096 != keyType )
            return ERROR_RSA_TYPE_MISMATCH;
        if( keyType != KEY_RSA2048 )
            return ERROR_RSA_TYPE_UNKNOWN;
        const quint8 *key = reinterpret_cast<const quint8 *>( certificate + certificateSignatureSize ) + 0x88;
        const int ret = CheckRsa( GetSha1( body ), signature, key, 0x100 );
        if( ret != ERROR_SUCCESS )
            return ret;

        // then check the certificate itself
        signatureType = qFromBigEndian<quint32>( certificate );
        signature = reinterpret_cast<const quint8 *>( certificate ) + 4;
        body = QByteArray( certificate + certificateSignatureSize, CertificateBodySize( keyType ) );
    }
}
