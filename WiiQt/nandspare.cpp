// SPDX-License-Identifier: GPL-3.0-only
#include "nandspare.h"
#include "tools.h"

#include <QMessageAuthenticationCode>

NandSpare::NandSpare()
{
}
void NandSpare::SetHMacKey( const QByteArray &key )
{
    hmacKey = key;
}

// The NAND controller keeps 4 bytes of ECC for each 512-byte quarter of a
// page, a Hamming code over its 4096 bits. Give every bit an address, its byte
// offset times 8 plus its index in the byte (0 = least significant): the second
// 16-bit word has bit k set when an odd number of the set bits have address bit
// k set, which is the XOR of the addresses of all the set bits. The first word
// does the same for the set bits with address bit k clear, so it is the second
// word inverted when the quarter holds an odd number of set bits. Both words
// use their low 12 bits and are stored little endian.
QByteArray NandSpare::CalcEcc( const QByteArray &in )
{
    if( in.size() != 0x800 )
        return QByteArray();

    // for each byte value: the XOR of the indexes of its set bits, and whether
    // it has an odd number of them (bit 3)
    static const QVector<quint8> byteSummary = []
    {
        QVector<quint8> summary( 256 );
        for( int value = 0; value < 256; value++ )
            for( int bit = 0; bit < 8; bit++ )
                if( value & ( 1 << bit ) )
                    summary[ value ] ^= bit | 8;
        return summary;
    }();

    QByteArray ret( 16, '\0' );
    const quint8 *data = reinterpret_cast<const quint8 *>( in.constData() );
    for( int quarter = 0; quarter < 4; quarter++ )
    {
        quint16 setAddresses = 0;
        bool oddCount = false;
        for( int offset = 0; offset < 512; offset++ )
        {
            const quint8 summary = byteSummary[ data[ quarter * 512 + offset ] ];
            setAddresses ^= summary & 7;
            if( summary & 8 )
            {
                setAddresses ^= offset << 3;
                oddCount = !oddCount;
            }
        }
        const quint16 clearAddresses = oddCount ? ( setAddresses ^ 0xfff ) : setAddresses;
        qToLittleEndian<quint16>( clearAddresses, reinterpret_cast<uchar *>( ret.data() + quarter * 4 ) );
        qToLittleEndian<quint16>( setAddresses, reinterpret_cast<uchar *>( ret.data() + quarter * 4 + 2 ) );
    }
    return ret;
}

void wbe32(void *ptr, quint32 val) { *(quint32*)ptr = qFromBigEndian( (quint32)val ); }
void wbe16(void *ptr, quint16 val) { *(quint16*)ptr = qFromBigEndian( val ); }

// reversing done by gray
static unsigned char hmac_key[ 20 ];

void fs_hmac_set_key(const char *key, int key_size)
{
    memset( hmac_key, 0, 0x14 );
    memcpy( hmac_key, key, key_size < 0x14 ? key_size : 0x14 );
}

void fs_hmac_generic( const unsigned char *data, int size, const unsigned char *extra, int extra_size, unsigned char *hmac )
{
    QMessageAuthenticationCode mac( QCryptographicHash::Sha1, QByteArray( (const char *)hmac_key, 0x14 ) );
    mac.addData( (const char *)extra, extra_size );
    mac.addData( (const char *)data, size );
    const QByteArray digest = mac.result();
    memcpy( hmac, digest.constData(), 0x14 );
}

void fs_hmac_meta( const unsigned char *super_data, short super_blk, unsigned char *hmac )
{
    unsigned char extra[ 0x40 ];

    memset( extra,0,0x40 );
    wbe16( extra + 0x12, super_blk );

    fs_hmac_generic( super_data, 0x40000, extra, 0x40, hmac );
}

void fs_hmac_data( const unsigned char *data, quint32 uid, const unsigned char *name, quint32 entry_n, quint32 x3, quint16 blk, unsigned char *hmac )
{
    //int i,j;
    unsigned char extra[ 0x40 ];
    memset( extra, 0, 0x40 );

    wbe32( extra, uid );

    memcpy( extra + 4, name, 12 );

    wbe16( extra + 0x12, blk );
    wbe32( extra + 0x14, entry_n );
    wbe32( extra + 0x18, x3 );

    //	fprintf(stderr,"extra (%s): \nX ",name);
    //	for(i=0;i<0x20;++i){
    //	    fprintf(stderr,"%02X ",extra[i]);
    //	    if(!((i+1)&0xf)) fprintf(stderr,"\nX ");
    //	}
    fs_hmac_generic( data, 0x4000, extra, 0x40, hmac );
}

QByteArray NandSpare::Get_hmac_data( const QByteArray &cluster, quint32 uid, const unsigned char *name, quint32 entry_n, quint32 x3, quint16 blk )
{
    //qDebug() << "NandSpare::Get_hmac_data" << hex << cluster.size() << uid << QString( QByteArray( (const char*)name, 12 ) ) << entry_n << x3 << blk;
    if( hmacKey.size() != 0x14 || cluster.size() != 0x4000 )
        return QByteArray();

    fs_hmac_set_key( hmacKey.data(), 0x14 );

    QByteArray ret( 0x14, '\xba' );
    fs_hmac_data( (const unsigned char *)cluster.data(), uid, name, entry_n, x3, blk, (unsigned char *)ret.data() );

    return ret;
}

QByteArray NandSpare::Get_hmac_meta( const QByteArray &cluster, quint16 super_blk )
{
    //qDebug() << "NandSpare::Get_hmac_meta" << hex << super_blk;
    if( hmacKey.size() != 0x14 || cluster.size() != 0x40000 )
    {
        //qDebug() << "NandSpare::Get_hmac_meta" << hex << hmacKey.size() << cluster.size();
        return QByteArray();
    }

    fs_hmac_set_key( hmacKey.data(), 0x14 );

    QByteArray ret( 0x14, '\0' );
    fs_hmac_meta( (const unsigned char *)cluster.data(), super_blk, (unsigned char *)ret.data() );

    return ret;
}
