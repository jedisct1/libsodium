#define TEST_NAME "pqsign_slhdsa_sha2128s"
#include "cmptest.h"

/* NIST ACVP signature generation vectors */

typedef struct SignVector_ {
    const char *sk;
    const char *rnd;
    const char *ctx;
    const char *msg;
    const char *sig_sha256;
} SignVector;

static const SignVector sign_vectors[] = {
    { /* tcId 161 */
      "9ae2f36b1eb8295acdaa5589d996788f06977d16ac51524d770152e02de29c8a"
      "db30f66d17e197683997000bc98342af9b0862379ca9f32edb1a2ef3a9262207",
      NULL,
      "0610d63cca608f79c617f1c311fb4cf35d63982536a41b2c305a21d56641ad21"
      "3b9b0253e8518f46642033680f25f91d936c184f78f6170864be8e59a6f399fa"
      "7f01e80b19df5f76b3111c4eac7febbeb4c7c9ff3b2c2324a61b3348c8425781"
      "6ee0e8fbe3aee55c6c547c9b1abe239707569cfd7408da68fdccb9fe3bcbca2f"
      "ac370ccf17f31551c53e07169520f0601a6e14937204b87bb0ffeff8ffab9a73"
      "6a12bc0b1e3d051ce90f022d848a68ecc5b8aad63f354269422b0d1d0ffe60c8"
      "6b8ba0fd0db518c44454c8b46dfaa7bd1dfef75f7305ff0b10cac037024a70b1"
      "c470282b4885ebbd181edb3f4052330362106780b0243893b7e983f97230e3",
      "20",
      "8ceee1f1b9feeb53f65e63a54c2ef252bfa4307df171ecdc2367923ef63d5223" },
    { /* tcId 474 */
      "d0b0fb515cd3af45e9ed5a1d0fc353e3b11400a7aed95abd9014e636519620dc"
      "1adcfa18412b67e12d1d61ce3f7c509035ed8b6716905997fcd621ada8b47e7b",
      "a93231432976f5c1dc08163840faf242",
      "",
      "f3a25a76de974724883a0360516ce2a460fdacae5544630b53abf2a2b96d4a53"
      "37282fd5acd48156e087888c81486ccfabd0a68b4e296a2378064a60ed28ac10"
      "c785a9be3c8e740789fad8c067db129d0cdfcb657e11d8e0e76b6321db0a50b8"
      "48ef6894e678af7736249c260a528edc28256b3ee1f4ff2f198f37eb05aa2b25"
      "20e212f6b73ac2771eac5a7d40f2701e5769cc0630719b5be61fcfa9f0cd2490"
      "a2dd197b70e645f42b9baf7c4fe54fe93927b8293bcd033a5d83dcfd2eee12cd"
      "28a9638fdbaa46109207d333abf8dec21cfe98029a4c39056cf425b7f6d7fbff"
      "ce5b742ea86ce7d12a537674d26f2e823bd2d42aeee1289dd70cfbc37b716309"
      "7ca6a3da7b1995f12886e4c3ea111168b7a02859e077a67235f0473d5d10570f"
      "176185e4d8e623632cb5a194545e8e1f4a59d3d3807b6a028b7cc19e7dc2a7ca"
      "1a382179305bc28b74a9d44b7931eef68fc50005da724839dab6409b72980d01"
      "001bc542541de44a5eae46c9b445b8cb1733368ac4a8e6e07b769615a52139ba"
      "72899032fc052ac650c4adc153c4af71cbe6bcab52808a914dc2487fe3350e0c"
      "6f998d63b683b1d3df890b4e3934a3c3f57a4ab42da95400ec46b5aed909505b"
      "13e7f5f688a5eb159aea55a78077d703712188339021f365901509a1994cbd34"
      "318bc6113814e57eaedad6210ee415f5e84ffb973e81e7d9f82d0a6d2399f070"
      "0b638b966dc0526cb9c7b477fbec939a832c3b89bdc998bc2234d18b819e4563"
      "52d10ea17f992224d8b860d73d090dcab98c0c69fd424219050b2f90e42b251a"
      "9ef28109b74c268f9638cbffe39dc852c4b6b6a6b8e456d3dac5eda628b95ca3"
      "b84475055bd2816f32c54e53151cdff2b1584941cfdd5e13f8dcdb38bb5955e4"
      "8be01cc29079aa0df7858417f84eb0b6fda9ff7e9de884d406057f06e079f5b7"
      "dc46a1c5d3dc9cb1d7e72a54b2651978e3bbb1b110312a2da6ef9f2d2b81f422"
      "da367c11c79372ae5a10b0c8162bc4a532aa88d59bcfee58576958458bf6c287"
      "af407f760a4c226c904c80fe8a8296ff342a23ed09a46359ad875deaff02fbdb"
      "0f3b4aad2af8d056979279fe289be0b553584787d2d1c2faeea96fdba3bafe0a"
      "4ba99a6b37e9577cb2f5becc9e51021c6201a4fd0d4684a9a682978174824c55"
      "5e174f2bb742b6f75555ce567a697c852ae35df0105c229bd452aeeee1add180"
      "4c38351ad62d00c0f1b5592fe159fb5470782f4602998e93322658b803a7adaf"
      "84b0b075bdedfe5a2a60899fef54c12d0ab1968e5d5630fcaef208d4872a217a"
      "544984a386050607078c9c33963d863bfbe0e3242201f80853367bc3f405e6c7"
      "931fdc758fbc0dedd6b990565e84332ab6fdda6df1b59a31be136094f3dcc097"
      "e2fbb7c9673d38d54ed4dabd32b71cb3cb6fa0b59dc8c24be944b2c8925bc2b0"
      "77c20d7b37fe9957b37836b400837571dcf2f0b58d375aef76eec80194eb4d84"
      "89da41a828f9a6bb242dedf7b8383ab14646b4e0e04b8bb86b3674ddb9be84a0"
      "70efec3a35bcb891d2d00118f0c526eacc81c0198cbd7375157664e18a798b26"
      "46debdde2307330660409e54c1a12fcf17fe5745e4cb7e2dce0f4268c218d171"
      "25c2b920953de823c7a5e40aeb428557df27f95beab0e900fe531c0c2bfaab44"
      "4b8a9647f90ef6115a41f6cecb7c81ea1c6d636d5d1dfbbb0ab32f8c4e4365bd"
      "73b0876d2da1c442945679e66cf3b32de06b4f90b81ef5d3f7c3e9bd518b67d3"
      "2762c17faa61566bfd1b8c52f0f27ff3718018b6168d20342f31ce830dc25e21"
      "a869d8ebe624adf822651dd9532405c647f680afac103c004ea8a3575a79d01b"
      "f5df76f5b9c6e9f12fc5c7528d6fdcd38929fcdddd53011f5f92b1cf16ddbde9"
      "b8ab4830f88fef44d35e02ae309c920077b935186288c73e106f84a80abc4f32"
      "73f7ee206f548dbf415f65a491118ee43abc8c651031e1a6ccb885854e30a339"
      "0394bfbf80cdbc041f4649432f93f695f4d3d8aef653c733b66fed2c59ac058a"
      "a3953887a683b7136a83b9d7649716bae4de3253bb47cf3b1c664238e02788d8"
      "1daedb454dda74262794f5c58fe399f8a7ce53e18523387edb86621ba9dfa760"
      "4948bbfe90bd8937c0b877f3c6aac17e81eb178887d121d9ac6b03d61135de9e"
      "88bb6f50611be4be57dbb3a7fce4eade5c7450887d2f1cb9991d19747be01274"
      "5f74d8b0881ef2d27494b8a48abaf6c5e07eb624a93d12606cf86f54ed58530f"
      "7f3d61f3aaca5d1398f9c6909088b1087106cdceef92b1c067837be6328bcb3a"
      "25482c3cc267ccad4da6b75bfe7ae4e7dea2dfb9927857ac79245b7677abba50"
      "54c40a747090aa50c05f47473f2be4c2f9f291ecdb20fe30bd9dcc6db88c0c95"
      "edf686e23cddda708ebbd990a81549469213028440a747dba647524a00390b99"
      "f0f05c887276d6fc77d29422fca5770fe7cca7c426fd85497ff85913da524223"
      "ddd6362024311239d72982c6f1c6d4005a2c9c425ce970261181ba84b0ae25fa"
      "9885e9d1a5d23c840f04ad962497ca3a7d09c1004cdba9c7a7dbf361b6223d85"
      "bfa65ebc01520a1c2ce91d05b1170205e270a7ed34e5a0f642ea23afef696d2c"
      "0a5fad269cadaa24f7f5e5edd2ebb2ca8be3ca244f47e46dcdfa69ac77011212"
      "d6eff163e28de8ac95f63519526ef1ac969bb1017b441cfbc38fb48459401b2c"
      "0e385bc39749653ce446686c43a8fd827ec3ec922e214b32b389ad47caccf2fd"
      "6278c150f06f6f832ddf22c776d08470d77f504c3d7da5d0884c3307cc931b07"
      "0dde3cc818d401cf0f290fd3f1d47ee69079dbe6d300dc9e40da24f23f7fac3d"
      "b2139bf4b615eab365244c1a1be5aaad3e728679d1ce1aa8d3f3dd038766f35c"
      "442bb99b81bd5917f3acb4eea8b0911eddac5832dbf1696bae1db2102dde6019"
      "12f5caad04875a97a5626a3a39c9c585030be1e77f06510fd9bd22db54fe7a5e"
      "e7eeb76e369529be94d8392d004228d1f8060ea73c4707ca6401422d46ee6fde"
      "906b7c629bbe8c12b21d2f87d0b6101beb69cac3dd0ac96350532dc2a7dcdcc3"
      "5f0ae4105d133ac3caecb205ab581d92c3ea0a23b2cfe9747bda76d68256fe65"
      "22dadfee49d405f58c7c93c67f443ec729b019a542ff9d3ff82de46309c73f5d"
      "b2324ae9204742dd8f4c22500ee1a2603e7f9dc2b4b0976cc3ff358bb19541ae"
      "cca1a821a57c47c772cd56d96c613f2eb996f94a760cff5a54ef66670eb5aae6"
      "268fb14d105bf637ca13ceb30beb5c2a6743415c7c673d7eefb87d9bb412da41"
      "8162c5c88ca771faf276b2b48aef13d18b1a7ae8f62c49eb573df58155e9ae7d"
      "c859a21ebce745e12c3788c55395bce43ad285628fa29a248182b0d1889e317b"
      "3b054a46d44da3107d098b9050ca6d080f7d208764ea8212a0766c60f7c2ebb8"
      "c8d990c09ecb625a59e94c12b43a9bede2a8947456fa54ccc6e81236a7fdf9ca"
      "1c40cbecb750b0a3f27781b9b649fab2ad135df18d07f994c648114f6e55d1db"
      "a2035cafed4901409a217c4f8e1b14d737818c79d99ccd78f0b835b9904bc56f"
      "c710d4ca2131343a8d368e5b80e94dfb01a19a34c498eb76cd7de121838e7728"
      "7cfc39db161579d1b55012c4139bf5d1dab8470773426b00ebebe09a03e98a9f"
      "fba1f675ba27b449a90d763098d762ae17e40b0d2d72c97372f302cb5f22df2c"
      "81ab9c75490db5e5c6757a3db5def3eeb63fbde2160b4a971640836f0d7bbe23"
      "4a2b0f8cc518eed4c62119780ae0b3f56310461d462a589037618d38e17c07e0"
      "ed851e68d457fefd5d030c6e9c82f9a47865ec145caca96994e3e4c4154cd8d3"
      "8fb5fa04852b5b4f24a2caef93ec741c26a384ba509696e889a3942fa722a028"
      "f3a05a109e1f48fd1f3caaf295320c28138be7b674cb73eac59924ce287a8cce"
      "956022a01587a70d5af985c4805c82ad71bdaa34f1358815406f97462da2f6a5"
      "002b4e17df7ee5bebfd8ecfde0b3595ddf51711f208dfae377011efb4667e646"
      "f66678dab961fee3dccac1ec1900175e6addad13e9ed0c78060879de61c28881"
      "c505fdf812c43b8c655a0c2c0600ecf1e080bdcee8ab4bf45e8a9ff5ee643de8"
      "f6c8ec05f1f7df28ac95bf35e16b03a5fd67429f",
      "34918a478579a8931dd3736f42c9fd0394b1f0ab87b54da0de0443892aab5a5c" }
};

#define MSG_MAXBYTES 2932

static unsigned char test_rnd[crypto_pqsign_slhdsa_sha2128s_SEEDBYTES];

static const char *
test_rng_name(void)
{
    return "test";
}

static void
test_rng_buf(void *const buf, const size_t size)
{
    assert(size <= sizeof test_rnd);
    memcpy(buf, test_rnd, size);
}

static uint32_t
test_rng_random(void)
{
    uint32_t r;

    test_rng_buf(&r, sizeof r);
    return r;
}

static const randombytes_implementation test_rng = { test_rng_name, test_rng_random, NULL, NULL,
                                                     test_rng_buf, NULL };

static size_t
unhex(unsigned char *bin, size_t bin_maxlen, const char *hex)
{
    size_t len = 0;

    assert(sodium_hex2bin(bin, bin_maxlen, hex, strlen(hex), NULL, &len, NULL) == 0);
    return len;
}

int
main(void)
{
    static const size_t flipped[] = { 0, 16 + 100, 16 + 2912 + 1000,
                                      crypto_pqsign_slhdsa_sha2128s_BYTES - 1 };
    static const unsigned char other[1] = { 0x2a };
    unsigned char      *pk;
    unsigned char      *sk;
    unsigned char      *sk2;
    unsigned char      *seed;
    unsigned char      *sig;
    unsigned char       sk_ref[crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES];
    unsigned char       msg[MSG_MAXBYTES];
    unsigned char       ctx[crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX];
    unsigned char       h[crypto_hash_sha256_BYTES];
    unsigned char       h_ref[crypto_hash_sha256_BYTES];
    unsigned long long  siglen;
    size_t              msglen, ctxlen, i;

    randombytes_set_implementation(&test_rng);

    pk   = (unsigned char *) sodium_malloc(crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES);
    sk   = (unsigned char *) sodium_malloc(crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES);
    sk2  = (unsigned char *) sodium_malloc(crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES);
    seed = (unsigned char *) sodium_malloc(crypto_pqsign_slhdsa_sha2128s_SEEDBYTES);
    sig  = (unsigned char *) sodium_malloc(crypto_pqsign_slhdsa_sha2128s_BYTES);

    for (i = 0; i < sizeof test_rnd; i++) {
        test_rnd[i] = (unsigned char) (i + 1);
    }
    assert(crypto_pqsign_slhdsa_sha2128s_keypair(pk, sk) == 0);

    /* The seed may share its buffer with the public key */
    memcpy(seed, test_rnd, crypto_pqsign_slhdsa_sha2128s_SEEDBYTES);
    assert(crypto_pqsign_slhdsa_sha2128s_seed_keypair(seed, sk2, seed) == 0);
    assert(memcmp(seed, pk, crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES) == 0);
    assert(memcmp(sk2, sk, crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES) == 0);

    assert(crypto_pqsign_slhdsa_sha2128s_detached(sig, &siglen, guard_page, 0, sk) == 0);
    assert(siglen == crypto_pqsign_slhdsa_sha2128s_BYTES);
    assert(crypto_pqsign_slhdsa_sha2128s_verify_detached(sig, guard_page, 0, pk) == 0);
    assert(crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(sig, NULL, 0, guard_page, 0, pk) ==
           0);

    for (i = 0; i < sizeof flipped / sizeof flipped[0]; i++) {
        sig[flipped[i]] ^= 0x01;
        assert(crypto_pqsign_slhdsa_sha2128s_verify_detached(sig, guard_page, 0, pk) == -1);
        sig[flipped[i]] ^= 0x01;
    }
    assert(crypto_pqsign_slhdsa_sha2128s_verify_detached(sig, other, sizeof other, pk) == -1);
    pk[0] ^= 0x01;
    assert(crypto_pqsign_slhdsa_sha2128s_verify_detached(sig, guard_page, 0, pk) == -1);
    pk[0] ^= 0x01;
    pk[31] ^= 0x01;
    assert(crypto_pqsign_slhdsa_sha2128s_verify_detached(sig, guard_page, 0, pk) == -1);
    pk[31] ^= 0x01;
    assert(crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(sig, guard_page, 0, other,
                                                             sizeof other, pk) == -1);

    /* A context or a message that is too long is rejected without being read */
    assert(crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(
               sig, guard_page, 0, guard_page, crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX + 1,
               pk) == -1);
    assert(crypto_pqsign_slhdsa_sha2128s_verify_detached(
               sig, guard_page, crypto_pqsign_slhdsa_sha2128s_MESSAGEBYTES_MAX + 1, pk) == -1);
    assert(crypto_pqsign_slhdsa_sha2128s_detached(
               sig, NULL, guard_page, crypto_pqsign_slhdsa_sha2128s_MESSAGEBYTES_MAX + 1,
               sk) == -1);

    /* A failed signature leaves nothing in the output buffer */
    memset(sig, 0xa5, crypto_pqsign_slhdsa_sha2128s_BYTES);
    siglen = 1;
    assert(crypto_pqsign_slhdsa_sha2128s_detached_ctx(
               sig, &siglen, guard_page, 0, guard_page,
               crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX + 1, sk) == -1);
    assert(siglen == 0 && sodium_is_zero(sig, crypto_pqsign_slhdsa_sha2128s_BYTES));

    /* Same thing with a corrupted secret key */
    sk[0] ^= 0x01;
    memset(sig, 0xa5, crypto_pqsign_slhdsa_sha2128s_BYTES);
    siglen = 1;
    assert(crypto_pqsign_slhdsa_sha2128s_detached(sig, &siglen, guard_page, 0, sk) == -1);
    assert(siglen == 0 && sodium_is_zero(sig, crypto_pqsign_slhdsa_sha2128s_BYTES));

    assert(crypto_pqsign_slhdsa_sha2128s_bytes() == crypto_pqsign_slhdsa_sha2128s_BYTES);
    assert(crypto_pqsign_slhdsa_sha2128s_publickeybytes() ==
           crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES);
    assert(crypto_pqsign_slhdsa_sha2128s_secretkeybytes() ==
           crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES);
    assert(crypto_pqsign_slhdsa_sha2128s_seedbytes() == crypto_pqsign_slhdsa_sha2128s_SEEDBYTES);
    assert(crypto_pqsign_slhdsa_sha2128s_contextbytes_max() ==
           crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX);
    assert(crypto_pqsign_slhdsa_sha2128s_messagebytes_max() ==
           crypto_pqsign_slhdsa_sha2128s_MESSAGEBYTES_MAX);

    printf("api: ok\n");

    for (i = 0; i < sizeof sign_vectors / sizeof sign_vectors[0]; i++) {
        const SignVector *v = &sign_vectors[i];

        /* A secret key starts with its seed, and the seed may share its buffer with the key */
        assert(unhex(sk_ref, sizeof sk_ref, v->sk) == sizeof sk_ref);
        memcpy(sk, sk_ref, crypto_pqsign_slhdsa_sha2128s_SEEDBYTES);
        assert(crypto_pqsign_slhdsa_sha2128s_seed_keypair(pk, sk, sk) == 0);
        assert(memcmp(sk, sk_ref, sizeof sk_ref) == 0);
        assert(memcmp(pk, sk_ref + 32, crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES) == 0);

        /* Deterministic vectors use the first half of the public key as randomness */
        if (v->rnd != NULL) {
            assert(unhex(test_rnd, sizeof test_rnd, v->rnd) == 16);
        } else {
            memcpy(test_rnd, pk, 16);
        }
        msglen = unhex(msg, sizeof msg, v->msg);
        ctxlen = unhex(ctx, sizeof ctx, v->ctx);
        assert(crypto_pqsign_slhdsa_sha2128s_detached_ctx(sig, NULL, msg, msglen, ctx, ctxlen,
                                                          sk) == 0);
        crypto_hash_sha256(h, sig, crypto_pqsign_slhdsa_sha2128s_BYTES);
        assert(unhex(h_ref, sizeof h_ref, v->sig_sha256) == sizeof h_ref);
        assert(memcmp(h, h_ref, sizeof h) == 0);
        assert(crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(sig, msg, msglen, ctx, ctxlen,
                                                                 pk) == 0);
    }

    printf("acvp: ok\n");

    sodium_free(sig);
    sodium_free(seed);
    sodium_free(sk2);
    sodium_free(sk);
    sodium_free(pk);

    return 0;
}
