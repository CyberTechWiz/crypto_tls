// gcc sha256sum.c -o sha256sum -lcrypto
// ./sha256sum /etc/hosts
// calculates the hash of a given file in blocks and outputs it
// EVP_MD_CTX context maintains state across multiple calls to EVP_DigestUpdate()
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>

#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/err.h>

#define DATA_BLOCK_SIZE 4096

int main(int argc, char **argv)
{
    int ret = EXIT_FAILURE;
    
    // Инициализировать указатели NULL-ами, чтобы goto err не освобождалось то, что еще не выделено
    EVP_MD_CTX *ctx = NULL;
    // The EVP_MD type is a structure for digest method implementation.
    EVP_MD *sha256 = NULL;
    unsigned char *outdigest = NULL;
    // Как я понимаю, EVP_MD_CTX - структура для конкретного экземпляра вычисления алгоритмом, а EVP_MD - структура для алгоритма
    FILE *fp = NULL;

    const char *path;
    
    if (argc < 2)
    {
        path = (const char *)"test";
    }
    else
    {
        path = (const char *)argv[1];
    }


    fp = fopen(path, "rb");
    if (fp == NULL)
    {
        perror(path);
        goto err;
    }


    //! Create a context for the digest operation 
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL)   
    {
        goto err;
    }

    //! Fetches the digest implementation for the SHA256 algorithm, using the "default" library context
    sha256 = EVP_MD_fetch(NULL, "SHA256", NULL);
    if (sha256 == NULL)
    {
        goto err;
    }

    //! Initialise the digest operation
    /*
    EVP_DigestInit_ex2() sets up digest context ctx to use a digest type. 
    type is typically supplied by a function such as EVP_sha1(), or 
    a value explicitly fetched with EVP_MD_fetch(). ctx MUST NOT be NULL.
    The parameters params are set on the context after initialisation.
    The type parameter can be NULL if ctx has been already initialized with 
    another EVP_DigestInit_ex() call and has not been reset with EVP_MD_CTX_reset().
    */
    // Т.е. EVP_DigestInit_ex2() связывает EVP_MD_CTX с EVP_MD
    // EVP_DigestInit_ex() принимал устаревший параметр ENGINE, связанный с устаревшей архитектурой
    if (!EVP_DigestInit_ex2(ctx, sha256, NULL))
    {
        goto err;
    }


    //! Reads the file block by block and passes each block to the hash calculation function
    unsigned char data_block[DATA_BLOCK_SIZE];
    size_t reading_bytes;
    while ((reading_bytes = fread(data_block, 1, DATA_BLOCK_SIZE, fp)) > 0)
    {
        //! Pass the message to be digeste
        /*
        EVP_DigestUpdate() Hashes cnt bytes of data at d into the digest context ctx. 
        This function can be called several times on the same ctx to hash additional data. 
        */ 
        if (!EVP_DigestUpdate(ctx, data_block, reading_bytes))
        {
            goto err;
        }
    }
    if (ferror(fp))
    {
        perror("fread");
        goto err;
    }


    //! Allocate the output buffer
    /* В данной программе можно было просто создать unsigned char массив на 32 байта, 
    но OPENSSL_malloc позволяет выделить требуемое колиество памяти на тот случай, 
    если неизвестно, какой именно алгоритм применяется и соотетственно необходимый размер*/
    // EVP_MD_get_size() returns the digest or block size in bytes or -1 for failure.
    int EVP_MD_digest_size = EVP_MD_get_size(sha256);
    if (EVP_MD_digest_size <= 0)
    {
        goto err;
    }
    
    outdigest = OPENSSL_malloc(EVP_MD_digest_size);
    if (outdigest == NULL)
    {
        goto err;
    }


    //! Calculate the digest itself
    /*
    Retrieves the digest value from ctx and places it in md. If the s parameter is not NULL 
    then the number of bytes of data written (i.e. the length of the digest) will be written 
    to the integer at s. After calling EVP_DigestFinal_ex() no additional calls to 
    EVP_DigestUpdate() can be made, but EVP_DigestInit_ex2() can be called to 
    initialize a new digest operation. ctx MUST NOT be NULL.
    */
    unsigned int len = 0;
    if (!EVP_DigestFinal_ex(ctx, outdigest, &len))
    {
        goto err;
    }

    //! Check the actual size of the resulting hash.
    if (EVP_MD_digest_size != len)
    {
        fprintf(stderr, "Unexpected digest length\n");
    }


    //! Print out the digest result
    // Debug output
    BIO_dump_fp(stdout, outdigest, len);
    printf("\n");

    // Output
    for (int i = 0; i < len; i++)
    {
        printf("%02" PRIx8, outdigest[i]);
    }
    printf("\n");

    ret = EXIT_SUCCESS;


    err:
    // Clean up all the resources we allocated
    OPENSSL_free(outdigest);
    EVP_MD_free(sha256);
    EVP_MD_CTX_free(ctx);

    if (fp != NULL)
    {
        fclose(fp);
    }

    if (ret != EXIT_SUCCESS)
    {
        ERR_print_errors_fp(stderr);
    }
    
    return ret;
}