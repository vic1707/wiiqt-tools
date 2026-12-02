// SPDX-License-Identifier: GPL-3.0-only AND GPL-2.0-only
// giantpune's WiiQt code is GPL-3.0-only; the parts marked below are
// Segher Boessenkool's, GPL-2.0-only, which GPLv3 code cannot be combined with.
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

// --- Segher Boessenkool, Copyright 2007,2008, GPL-2.0-only: parity and calc_ecc from his Wii tools' tools.c ---
quint8 NandSpare::Parity( quint8 x )
{
    quint8 y = 0;
    while( x )
    {
        y ^= ( x & 1 );
        x >>= 1;
    }
    return y;
}

QByteArray NandSpare::CalcEcc( const QByteArray &in )
{
    if( in.size() != 0x800 )
        return QByteArray();

    quint8 a[ 12 ][ 2 ];
    quint32 a0, a1;
    quint8 x;

    QByteArray ret( 16, '\0' );
    char* ecc = ret.data();
    const char* data = in.data();

    for( int k = 0; k < 4; k++ )
    {
        memset( a, 0, sizeof a );
        for( int i = 0; i < 512; i++ )
        {
            x = data[ i ];
            for( int j = 0; j < 9; j++ )
                a[ 3 + j ][ ( i >> j ) & 1 ] ^= x;
        }

        x = a[ 3 ][ 0 ] ^ a[ 3 ][ 1 ];
        a[ 0 ][ 0 ] = x & 0x55;
        a[ 0 ][ 1 ] = x & 0xaa;
        a[ 1 ][ 0 ] = x & 0x33;
        a[ 1 ][ 1 ] = x & 0xcc;
        a[ 2 ][ 0 ] = x & 0x0f;
        a[ 2 ][ 1 ] = x & 0xf0;

        for( int j = 0; j < 12; j++ )
        {
            a[ j ][ 0 ] = Parity( a[ j ][ 0 ]);
            a[ j ][ 1 ] = Parity( a[ j ][ 1 ]);
        }
        a0 = a1 = 0;

        for( int j = 0; j < 12; j++ )
        {
            a0 |= a[ j ][ 0 ] << j;
            a1 |= a[ j ][ 1 ] << j;
        }
        ecc[ 0 ] = a0;
        ecc[ 1 ] = a0 >> 8;
        ecc[ 2 ] = a1;
        ecc[ 3 ] = a1 >> 8;

        data += 512;
        ecc += 4;
    }
    return ret;
}
// --- end of Segher Boessenkool's code ---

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
