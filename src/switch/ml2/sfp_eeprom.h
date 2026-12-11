#ifndef ML2_SFP_EEPROM_H
#define ML2_SFP_EEPROM_H
/* exchange returns one allocated reply line, freed by the reader.
 * Returns 0, a negative errno, or ML2_SFP_NO_MODULE (cage empty or EEPROM not read yet). */
#define ML2_SFP_NO_MODULE 1
int ml2_sfp_eeprom(int (*exchange)(void *, const char *, char **), void *ud,
                  const char *cage, unsigned char bytes[512], unsigned *generation);
#endif
