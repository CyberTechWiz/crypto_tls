// gcc sha256.c -o sha256 -lcrypto
// ./sha256 "Hello World!"
// calculates and outputs the hash of the input string
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>

#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/err.h>

int main(int argc, char **argv) 
{
    int ret = EXIT_FAILURE;


    const unsigned char *msg;
    if (argc < 2)
    {
        msg = (const unsigned char *)"Hello World!";
    }
    else
    {
        msg = (const unsigned char *)argv[1];
    }


    // Инициализировать указатели NULL-ами, чтобы goto err не освобождалось то, что еще не выделено
    EVP_MD_CTX *ctx = NULL;
    // The EVP_MD type is a structure for digest method implementation.
    EVP_MD *sha256 = NULL;
    unsigned char *outdigest = NULL;
    // Как я понимаю, EVP_MD_CTX - структура для конкретного экземпляра вычисления алгоритмом, а EVP_MD - структура для алгоритма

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
    
    
    //! Pass the message to be digeste
    /*
    EVP_DigestUpdate() Hashes cnt bytes of data at d into the digest context ctx. 
    This function can be called several times on the same ctx to hash additional data. 
    */ 
    // strlen((const char *)msg), так как msg - указатель
    if (!EVP_DigestUpdate(ctx, msg, strlen((const char *)msg)))
    {
        goto err;
    }
    

    //! Allocate the output buffer
    /* В данной программе можно было просто создать unsigned char массив на 32 байта, 
    но OPENSSL_malloc позволяет выделить требуемое колиество памяти на тот случай, 
    если неизвестно, какой именно алгоритм применяется и соотетственно необходимый размер*/
    outdigest = OPENSSL_malloc(EVP_MD_get_size(sha256));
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
    if (EVP_MD_get_size(sha256) != len)
    {
        printf("The actual length of the recorded hash does not match the length expected for this function.");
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
    
    if (ret != EXIT_SUCCESS)
    {
        ERR_print_errors_fp(stderr);
    }
    
    return ret;
}